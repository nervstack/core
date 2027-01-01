"""Guarded AWS service clients, adaptive retries and bounded execution."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from collections.abc import Callable, Coroutine, Iterator, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar, copy_context
from dataclasses import dataclass, field
from pathlib import Path
from threading import Lock, get_ident
from types import MappingProxyType
from typing import Any, TypeVar

import boto3
import botocore
from botocore.client import BaseClient
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
    UnauthorizedSSOTokenError,
)
from botocore.loaders import Loader
from botocore.model import OperationModel
from botocore.session import Session as ConfigSession

from nervstack.paths import PathError, directory, regular_file

T = TypeVar("T")

# Boto3 service names and exact SDK operation names. IAM names can differ.
READ_ONLY_OPERATIONS = MappingProxyType(
    {
        "ec2": frozenset(
            {
                "DescribeInstances",
                "DescribeVolumes",
                "DescribeSnapshots",
                "DescribeAddresses",
                "DescribeNatGateways",
                "DescribeVpcEndpoints",
            }
        ),
        "rds": frozenset({"DescribeDBInstances"}),
        "elbv2": frozenset(
            {
                "DescribeLoadBalancers",
                "DescribeTargetGroups",
                "DescribeTargetHealth",
                "DescribeTags",
            }
        ),
        "s3": frozenset(
            {
                "ListBuckets",
                "GetBucketLocation",
                "GetBucketLifecycleConfiguration",
                "ListMultipartUploads",
                "ListParts",
            }
        ),
        "cloudwatch": frozenset({"GetMetricData"}),
        "pricing": frozenset({"GetProducts"}),
        "ce": frozenset({"GetSavingsPlansCoverage"}),
        "cost-optimization-hub": frozenset({"ListRecommendations"}),
        "sts": frozenset({"GetCallerIdentity"}),
    }
)


class AWSReadOnlyViolation(Exception):
    """A local policy failure, distinct from retryable SDK and remote IAM errors."""

    def __init__(self, service: str, operation: str) -> None:
        self.service = service
        self.operation = operation
        super().__init__(f"NervStack read-only policy blocked {service}:{operation}")


class AWSScanInProgress(Exception):
    """Overlapping scans could share process-wide Moto credentials and transport."""


_scan_lock = Lock()


@contextmanager
def exclusive_aws_access() -> Iterator[None]:
    """Keep CLI/API scans and identity checks out of each other's AWS environment."""
    if not _scan_lock.acquire(blocking=False):
        raise AWSScanInProgress("Another NervStack AWS scan or identity check is in progress")
    try:
        yield
    finally:
        _scan_lock.release()


@dataclass(frozen=True)
class ScanWarning:
    """Non-fatal warning emitted when a single AWS region or service call fails."""

    scope: str
    code: str
    message: str


MAX_REQUESTS = 5000
MAX_PAGES = 500
PROFILE_PATTERN = r"[A-Za-z0-9_][A-Za-z0-9_.@+=,-]{0,127}"


class ProviderError(Exception):
    """A bounded, customer-safe error. Never forward raw SDK messages."""

    def __init__(self, message: str, status: int = 422, *, guidance: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.guidance = guidance


class AuthenticationError(ProviderError):
    """The current AWS connection is no longer usable."""


_LOGIN = "For an AWS login profile, run aws login --profile NAME with AWS CLI 2.32.0 or newer."
_SSO = "For IAM Identity Center, run aws sso login --profile NAME."
_RENEW = (
    f"{_LOGIN}\n{_SSO}\nReplace NAME with the profile that supplies your credentials. "
    "For temporary keys, renew the full set including the session token at its source."
)


def provider_error(exc: Exception) -> ProviderError:
    code = type(exc).__name__
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code", "")
    if code == "MissingDependencyException":
        return AuthenticationError(
            "This profile needs optional AWS login support. Install it in the NervStack "
            "environment, then restart NervStack.",
            guidance=(
                "Enable the AWS Common Runtime (CRT) for the installed SDK.\n"
                f'python -m pip install --only-binary=:all: "botocore[crt]=={botocore.__version__}"'
                f"\n{_LOGIN} Replace NAME with your login profile."
            ),
        )
    if code in {"ModuleNotFoundError", "ImportError"}:
        return AuthenticationError(
            "An AWS sign-in component is missing. Check the selected profile's SDK requirements."
        )
    if code in {"FileNotFoundError", "PermissionError"}:
        return AuthenticationError(
            "Cannot access the AWS login configuration or credential helper. "
            "Check the selected profile and installed helper."
        )
    if isinstance(exc, UnauthorizedSSOTokenError) or code in {
        "SSOTokenLoadError",
        "TokenRetrievalError",
    }:
        return AuthenticationError(
            "Your AWS SSO session is missing or expired. Sign in again and reconnect.",
            guidance=f"{_SSO} Replace NAME with your SSO profile.",
        )
    if code == "LoginInsufficientPermissions":
        return AuthenticationError(
            "AWS denied sign-in. Ask your IAM administrator to check AWS login permissions.", 403
        )
    if code in {
        "LoginRefreshRequired",
        "LoginTokenLoadError",
        "LoginInvalidCachedTokenError",
        "LoginAuthorizationCodeError",
        "LoginError",
    }:
        return AuthenticationError(
            "Your AWS login session is missing or expired. Sign in again and reconnect.",
            guidance=f"{_LOGIN} Replace NAME with your login profile.",
        )
    if code in {
        "ExpiredToken",
        "ExpiredTokenException",
        "RequestExpired",
    } or (isinstance(exc, RuntimeError) and "credentials are still expired" in str(exc)):
        return AuthenticationError(
            "AWS session expired. Renew your session and reconnect.", guidance=_RENEW
        )
    if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "OptInRequired"}:
        return ProviderError(
            "AWS denied access. Ask your IAM administrator to check role permissions and "
            "region access.",
            403,
            guidance="Use a restricted read-only IAM role. Check the required reads against "
            "deploy/aws-readonly-audit-policy.json. STS cannot verify these permissions.",
        )
    if code in {
        "Throttling",
        "ThrottlingException",
        "RequestLimitExceeded",
        "SlowDown",
        "TooManyRequestsException",
    }:
        return ProviderError(
            "AWS throttled requests. Wait before retrying or select fewer regions.", 429
        )
    if code in {
        "EndpointConnectionError",
        "ConnectTimeoutError",
        "ConnectionClosedError",
        "ProxyConnectionError",
        "ReadTimeoutError",
        "SSLError",
        "ConnectionError",
        "TimeoutError",
        "HTTPClientError",
    }:
        return ProviderError(
            "Cannot reach AWS. Check your network, proxy and region, then retry.", 502
        )
    if code in {"ConfigParseError", "InvalidConfigError", "ProfileNotFound", "ConfigNotFound"}:
        return AuthenticationError(
            "AWS profile unavailable. Check your local AWS configuration and the source "
            "profile for any assumed role."
        )
    if code in {"NoCredentialsError", "PartialCredentialsError"}:
        return AuthenticationError(
            "AWS credentials are missing or incomplete. Check your profile and sign in locally.",
            guidance=_RENEW,
        )
    if code in {"CredentialRetrievalError", "JSONDecodeError"}:
        return AuthenticationError(
            "Your credential provider could not supply AWS credentials. Check its sign-in "
            "and retry the selected profile.",
            guidance="If this profile uses a trusted credential process, verify that its helper "
            "is installed and signed in. For an assumed role, check the source profile.",
        )
    if code in {
        "InvalidClientTokenId",
        "UnrecognizedClientException",
        "SignatureDoesNotMatch",
        "InvalidAccessKeyId",
        "AuthFailure",
        "InvalidToken",
    }:
        return AuthenticationError(
            "AWS rejected these credentials. Verify your selected profile and renew its session.",
            guidance=_RENEW,
        )
    return ProviderError("AWS request failed. Check your connection, credentials and region.", 502)


def _unsafe_profiles() -> AuthenticationError:
    return AuthenticationError(
        "AWS profiles are hidden because the configuration could not be trusted.",
        guidance=(
            "In Windows Security properties, check write access to the AWS folder, its parents "
            "and files. Use trusted local folders without links or redirects."
            if os.name == "nt"
            else "Check each parent directory for unsafe ownership, shared write access or "
            "links. Use a private AWS directory you own (0700) and regular files (0600)."
        ),
    )


def _trusted_profiles() -> None:
    # Only SDK-owned locations selected by the local operator. Never accept HTTP paths.
    for key, name in (
        ("AWS_CONFIG_FILE", "config"),
        ("AWS_SHARED_CREDENTIALS_FILE", "credentials"),
    ):
        default = Path.home() / ".aws" / name
        try:
            path = Path(os.environ.get(key, str(default))).expanduser()
        except RuntimeError:
            raise _unsafe_profiles() from None
        if str(path) == os.devnull:
            continue
        if not path.is_absolute() or os.path.expandvars(str(path)) != str(path):
            raise AuthenticationError("Use absolute paths for local AWS configuration.")
        try:
            exists = regular_file(path).exists()
            if os.name == "posix" and path.parent.exists():
                parent = path.parent.stat()
                if parent.st_uid != os.geteuid():
                    raise _unsafe_profiles()
                if parent.st_mode & 0o022:
                    raise AuthenticationError(
                        "AWS profiles are hidden because other users can write to the AWS "
                        "configuration directory.",
                        guidance=(
                            "After verifying you own the directory, run chmod 700 ~/.aws "
                            "in a terminal. Then check profiles again."
                            if path == default
                            else "Verify you own the configured AWS directory. Restrict it to 0700 "
                            "and check profiles again."
                        ),
                    )
            # The SDK may run a configured credential process. Check the full chain
            # even when one of the two optional files is missing.
            directory(path.parent, output=exists, strict_parents=True)
            if not exists:
                continue
            info = path.stat()
            if os.name == "posix" and info.st_uid != os.geteuid():
                raise _unsafe_profiles()
            if os.name == "posix" and info.st_mode & 0o022:
                raise AuthenticationError(
                    "AWS profiles are hidden because other users can write to an AWS "
                    "configuration file.",
                    guidance=(
                        f"Verify you own the file, then run chmod 600 ~/.aws/{name} and check "
                        "profiles again."
                        if path == default
                        else "Verify you own the configured AWS files. Restrict them to 0600 "
                        "and check profiles again."
                    ),
                )
        except (OSError, PathError):
            raise _unsafe_profiles() from None


def profile_names() -> list[str]:
    """Enumerate local configuration only. Do not resolve credentials here."""
    _trusted_profiles()
    try:
        names = ConfigSession().available_profiles
    except (BotoCoreError, OSError, ValueError) as exc:
        raise provider_error(exc) from None
    return sorted(name for name in names if re.fullmatch(PROFILE_PATTERN, name))[:100]


def supported_regions() -> list[str]:
    """Use packaged endpoint metadata, never DescribeRegions."""
    loader = Loader(
        extra_search_paths=[Loader.BUILTIN_DATA_PATH], include_default_search_paths=False
    )
    partitions = loader.load_data("endpoints")["partitions"]
    return sorted(next(p["regions"] for p in partitions if p["partition"] == "aws"))


def validate_regions(regions: list[str]) -> None:
    if not 1 <= len(regions) <= 32 or len(set(regions)) != len(regions):
        raise ProviderError("Choose 1 to 32 AWS regions without duplicates.")
    if not set(regions).issubset(supported_regions()):
        raise ProviderError("Choose supported commercial AWS regions such as us-east-1.")


@dataclass(frozen=True)
class Identity:
    account: str
    principal: str


@dataclass
class _Operation:
    session: boto3.Session = field(repr=False)
    lock: Lock = field(default_factory=Lock)
    requests: int = 0
    notes: set[str] = field(default_factory=set)


_operation: ContextVar[_Operation | None] = ContextVar("aws_operation", default=None)


@contextmanager
def _private_login() -> Iterator[None]:
    # SDK refresh warnings can include raw process stderr or SSO exceptions.
    thread = get_ident()
    loggers = [logging.getLogger(name) for name in ("botocore.credentials", "botocore.tokens")]

    def other_thread(record: logging.LogRecord) -> bool:
        return thread != get_ident()

    for logger in loggers:
        logger.addFilter(other_thread)
    try:
        yield
    finally:
        for logger in loggers:
            logger.removeFilter(other_thread)


def _profile_session(profile: str | None, region: str) -> boto3.Session:
    if profile is None:
        _trusted_profiles()
    elif profile not in profile_names():
        raise AuthenticationError("Choose an existing AWS profile and reconnect.")
    # Never inherit an earlier selection via boto3.DEFAULT_SESSION. Snapshot credentials
    # once so an SDK refresh cannot change account between STS and the final worker.
    source = ConfigSession(profile=profile)
    source.set_config_variable("region", region)
    if profile:
        # Preserve configured role chains but never fall through to an unrelated host identity.
        resolver = source.get_component("credential_provider")
        for method in ("env", "iam-role", "container-role", "boto-config", "ec2-credentials-file"):
            resolver.remove(method)
    credentials = source.get_credentials()
    if credentials is None:
        raise NoCredentialsError()
    frozen = credentials.get_frozen_credentials()
    if not frozen.access_key or not frozen.secret_key:
        raise PartialCredentialsError(provider="AWS", cred_var="credentials")
    return boto3.Session(
        aws_access_key_id=frozen.access_key,
        aws_secret_access_key=frozen.secret_key,
        aws_session_token=frozen.token,
        region_name=region,
        profile_name=profile,
    )


@contextmanager
def live_access(
    profile: str | None, region: str, expected: Identity | None = None
) -> Iterator[Identity]:
    """Resolve and verify a fresh operation-local identity only after explicit consent."""
    with exclusive_aws_access():
        token = None
        try:
            # Any failure before identity verification invalidates a previous connection,
            # including network and IAM errors that can be non-fatal during inventory.
            try:
                with _private_login():
                    operation = _Operation(_profile_session(profile, region))
                token = _operation.set(operation)
                result = create_boto_client("sts", region).get_caller_identity()  # type: ignore[attr-defined]
            except (
                BotoCoreError,
                ClientError,
                OSError,
                ImportError,
                ValueError,
                RuntimeError,
            ) as exc:
                error = provider_error(exc)
                raise AuthenticationError(
                    str(error), error.status, guidance=error.guidance
                ) from None
            account = result.get("Account", "")
            arn = result.get("Arn", "")
            match = re.fullmatch(
                r"arn:aws:(?:sts|iam)::([0-9]{12}):(assumed-role|user|role|federated-user)/([a-zA-Z0-9+=,.@_/-]+)",
                arn,
            )
            if not match or account != match[1]:
                raise AuthenticationError(
                    "Choose a supported non-root AWS role or user and reconnect."
                )
            name = match[3].rsplit("/", 1)[0] if match[2] == "assumed-role" else match[3]
            identity = Identity(account, f"{match[2]}/{name}")
            if expected and identity != expected:
                raise AuthenticationError(
                    "AWS identity changed. Reconnect and review the account again.", 403
                )
            yield identity
        except (BotoCoreError, ClientError) as exc:
            raise provider_error(exc) from None
        finally:
            if token is not None:
                _operation.reset(token)


def modeled_requests() -> int | None:
    operation = _operation.get()
    return operation.requests if operation else None


def operation_notes() -> list[str]:
    operation = _operation.get()
    return sorted(operation.notes) if operation else []


def build_boto_config(
    max_attempts: int = 8,
    max_pool_connections: int = 32,
    connect_timeout: float = 5.0,
    read_timeout: float = 20.0,
) -> Config:
    """Create a botocore Config with adaptive retry mode for throttling resilience."""
    return Config(
        retries={"max_attempts": max_attempts, "mode": "adaptive"},
        max_pool_connections=max_pool_connections,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
    )


def create_boto_client(
    service_name: str,
    region_name: str | None = None,
    session: boto3.Session | None = None,
    config: Config | None = None,
) -> BaseClient:
    """Reject unknown services before credential lookup and guard every modeled call."""
    if service_name not in READ_ONLY_OPERATIONS:
        raise AWSReadOnlyViolation(service_name, "CreateClient")
    cfg = config or build_boto_config()
    operation = _operation.get()
    if operation:
        cfg = cfg.merge(Config(ignore_configured_endpoint_urls=True))
        # Session construction of clients is not thread-safe. Calls on them run in parallel.
        with operation.lock:
            client = operation.session.client(service_name, region_name=region_name, config=cfg)
    else:
        sess = session or boto3.DEFAULT_SESSION or boto3.Session()
        client = sess.client(service_name, region_name=region_name, config=cfg)

    def enforce_read_only(model: OperationModel, **kwargs: Any) -> None:
        service = model.service_model.service_name
        if service != service_name or model.name not in READ_ONLY_OPERATIONS[service_name]:
            raise AWSReadOnlyViolation(service, model.name)

        if operation:
            with operation.lock:
                if operation.requests >= MAX_REQUESTS:
                    raise ProviderError(
                        "AWS request limit reached. Select fewer regions and retry."
                    )
                operation.requests += 1

    def record_failure(parsed: dict[str, Any], **kwargs: Any) -> None:
        if not operation or not parsed.get("Error"):
            return
        error = provider_error(ClientError(parsed, service_name))
        if isinstance(error, AuthenticationError):
            raise error
        if parsed["Error"].get("Code") != "NoSuchLifecycleConfiguration":
            with operation.lock:
                operation.notes.add(f"{service_name}: {error}")

    if operation:
        client.meta.events.register("after-call", record_failure)
    # This client-local event precedes validation, Stubber, signing and the retry loop.
    # Paginators and waiters dispatch through the same modeled client operations.
    client.meta.events.register_first("provide-client-params", enforce_read_only)
    return client


class AWSExecutionPool:
    """Bounded ThreadPoolExecutor + asyncio.Semaphore for non-blocking boto3 calls."""

    def __init__(self, max_workers: int = 16, max_concurrency: int = 24) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be positive")
        self._cancelled: list[Future[Any]] = []
        self._executor = ThreadPoolExecutor(
            max_workers=min(max_workers, max_concurrency),
            thread_name_prefix="nervstack-aws",
        )
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self.warnings: list[ScanWarning] = []

    async def run(self, fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        """Execute a synchronous boto3 callable off the event loop under bounded concurrency."""
        async with self._semaphore:
            worker = self._executor.submit(copy_context().run, fn, *args, **kwargs)
            try:
                return await asyncio.wrap_future(worker)
            except asyncio.CancelledError:
                # Cancelling an await cannot stop an already running SDK call.
                # Keep its result until shutdown so a late denial stays fatal.
                self._cancelled.append(worker)
                raise

    async def gather_tolerant(
        self,
        labeled_coros: Sequence[tuple[str, Coroutine[Any, Any, list[T]]]],
    ) -> list[T]:
        """Run regional coroutines concurrently, isolating partial AWS errors as warnings."""
        if not labeled_coros:
            return []

        results = await asyncio.gather(
            *(coro for _, coro in labeled_coros),
            return_exceptions=True,
        )
        merged: list[T] = []
        for (scope, _), outcome in zip(labeled_coros, results, strict=True):
            if isinstance(outcome, BaseException):
                if not isinstance(outcome, Exception) or isinstance(
                    outcome, (AWSReadOnlyViolation, ProviderError, PathError)
                ):
                    raise outcome
                if _operation.get() and not isinstance(
                    outcome, (BotoCoreError, ClientError, OSError)
                ):
                    raise outcome
                if isinstance(outcome, ClientError):
                    code = str(outcome.response.get("Error", {}).get("Code", "ClientError"))
                else:
                    code = type(outcome).__name__
                self.warnings.append(
                    ScanWarning(scope=scope, code=code, message="Regional collection failed.")
                )
                continue
            merged.extend(outcome)
        return merged

    def shutdown(self) -> None:
        """Release worker threads cleanly."""
        self._executor.shutdown(wait=True, cancel_futures=True)
        cancelled, self._cancelled = self._cancelled, []
        for worker in cancelled:
            if not worker.cancelled() and isinstance(
                error := worker.exception(), (AWSReadOnlyViolation, ProviderError, PathError)
            ):
                raise error


def is_access_denied(exc: Exception) -> bool:
    """Return True if an exception represents an AWS IAM permission or opt-in denial."""
    if not isinstance(exc, ClientError):
        return False
    code = str(exc.response.get("Error", {}).get("Code", ""))
    return code in {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "OptInRequired",
    }
