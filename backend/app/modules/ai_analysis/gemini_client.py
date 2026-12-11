"""Google Gemini API client wrapper module.

This is the SOLE module in the application permitted to import the Google GenAI SDK.
It enforces strict type safety: outbound prompts are rejected unless wrapped in RedactedText.
"""
import hashlib
import json
import logging
import time
from typing import TypeVar, Type, Tuple, Dict, Any, Callable, Optional
from pydantic import BaseModel, ValidationError

# The Google Gen AI Python SDK (google-genai>=3.0.0)
from google import genai
from google.genai import types
from google.genai.errors import APIError

from app.core.config import settings
from app.core.exceptions import (
    ServiceUnavailableException,
    RateLimitException,
    BadGatewayException,
    UnprocessableEntityException,
)
from app.modules.ai_analysis.redaction import RedactedText

logger = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)


def _get_genai_client() -> genai.Client:
    """Instantiate and configure GenAI client from settings."""
    if not settings.AI_ENABLED or not settings.GEMINI_API_KEY or not settings.GEMINI_API_KEY.strip():
        raise ServiceUnavailableException("AI features are disabled or GEMINI_API_KEY is not configured.")

    return genai.Client(
        api_key=settings.GEMINI_API_KEY,
        http_options=types.HttpOptions(
            api_version="v1beta",
            timeout=settings.AI_TIMEOUT_SECONDS * 1000,
        ),
    )


_HEALTH_CACHE_TTL_SECONDS = 60.0
_health_cache: Optional[Tuple[str, str, float, bool]] = None


def check_gemini_health() -> bool:
    """Verify the Gemini provider responds without consuming generation quota.

    Uses a lightweight model metadata lookup cached briefly in memory so
    repeated status polls do not hammer the provider or use call budget.
    """
    global _health_cache

    if not settings.AI_ENABLED or not settings.GEMINI_API_KEY or not settings.GEMINI_API_KEY.strip():
        return False

    key_fingerprint = hashlib.sha256(settings.GEMINI_API_KEY.encode("utf-8")).hexdigest()[:16]
    model = settings.GEMINI_MODEL
    now = time.monotonic()

    if _health_cache is not None:
        cached_key, cached_model, checked_at, cached_ok = _health_cache
        if cached_key == key_fingerprint and cached_model == model and (now - checked_at) < _HEALTH_CACHE_TTL_SECONDS:
            return cached_ok

    try:
        client = _get_genai_client()
        client.models.get(model=model)
        _health_cache = (key_fingerprint, model, now, True)
        return True
    except Exception as exc:
        logger.warning("Gemini provider health check failed for model %s: %s", model, type(exc).__name__)
        _health_cache = (key_fingerprint, model, now, False)
        return False


def _build_generate_content_config(
    system_instruction: str,
    response_schema: Type[T],
    temperature: float,
) -> types.GenerateContentConfig:
    """Build GenerateContentConfig with low thinking overhead for Gemini 3 models."""
    config_kwargs: Dict[str, Any] = {
        "system_instruction": system_instruction,
        "response_mime_type": "application/json",
        "response_schema": response_schema,
        "temperature": temperature,
        "max_output_tokens": settings.AI_MAX_OUTPUT_TOKENS,
    }
    if "gemini-3" in settings.GEMINI_MODEL.lower():
        config_kwargs["thinking_config"] = types.ThinkingConfig(
            thinking_level=types.ThinkingLevel.LOW,
        )
    return types.GenerateContentConfig(**config_kwargs)


def call_gemini_api(
    redacted_prompt: RedactedText,
    system_instruction: str,
    response_schema: Type[T],
    on_api_call: Optional[Callable[[], None]] = None,
) -> Tuple[T, Dict[str, Any], int, int, int]:
    """
    Sole sanctioned outbound function executing inference via the Google Gemini API.

    Safety Guarantee:
        Strictly enforces that the complete prompt is encapsulated in a RedactedText
        wrapper. Passing an unredacted string or arbitrary type raises TypeError.

    Returns:
        Tuple of (parsed_pydantic_model, response_dict, input_tokens, output_tokens, latency_ms)

    Raises:
        TypeError: If redacted_prompt is not an instance of RedactedText.
        ServiceUnavailableException: If AI is disabled or API key missing.
        RateLimitException: If 429 quota or rate limits are reached.
        BadGatewayException: On safety filter blocks, provider errors, or empty responses.
        UnprocessableEntityException: If the response fails schema validation after repair attempt.
    """
    # 1. Strict type check: Enforce RedactedText boundary
    if not isinstance(redacted_prompt, RedactedText):
        raise TypeError(
            "Unredacted input rejected: The complete prompt must be passed as a RedactedText instance."
        )

    client = _get_genai_client()

    # 2. Configure structured output generation
    config = _build_generate_content_config(
        system_instruction=system_instruction,
        response_schema=response_schema,
        temperature=settings.AI_TEMPERATURE,
    )

    max_retries = max(0, settings.AI_MAX_RETRIES)
    attempt = 0
    start_time = time.perf_counter()

    while attempt <= max_retries:
        attempt_start = time.perf_counter()
        try:
            logger.info(
                "Calling Gemini API (model=%s, schema=%s, prompt_chars=%d, attempt=%d/%d)",
                settings.GEMINI_MODEL,
                response_schema.__name__,
                len(redacted_prompt.text),
                attempt + 1,
                max_retries + 1,
            )

            if on_api_call:
                on_api_call()
            attempt_start = time.perf_counter()
            response = client.models.generate_content(
                model=settings.GEMINI_MODEL,
                contents=redacted_prompt.text,
                config=config,
            )

            latency_ms = int((time.perf_counter() - start_time) * 1000)

            # Check for safety filter blocks or empty candidates
            if not response.candidates or len(response.candidates) == 0:
                raise BadGatewayException("Gemini returned an empty response candidate set.")

            primary_candidate = response.candidates[0]
            finish_reason = getattr(primary_candidate, "finish_reason", None)
            finish_reason_str = str(finish_reason).upper() if finish_reason else ""
            if "SAFETY" in finish_reason_str or "BLOCKED" in finish_reason_str:
                raise BadGatewayException("AI generation was blocked by safety filters.")

            raw_text = response.text
            if not raw_text or not raw_text.strip():
                raise BadGatewayException("AI provider returned an empty response payload.")

            # Extract token metrics if available
            input_tokens = 0
            output_tokens = 0
            if response.usage_metadata:
                input_tokens = getattr(response.usage_metadata, "prompt_token_count", 0) or 0
                output_tokens = getattr(response.usage_metadata, "candidates_token_count", 0) or 0

            # 3. Validate against Pydantic schema
            parsed_model, response_dict = _validate_or_repair_response(
                client=client,
                raw_text=raw_text,
                response_schema=response_schema,
                system_instruction=system_instruction,
                on_api_call=on_api_call,
            )

            attempt_elapsed_s = time.perf_counter() - attempt_start
            logger.info(
                "Gemini API call succeeded (attempt=%d/%d, elapsed_s=%.2f, model=%s, schema=%s, prompt_chars=%d)",
                attempt + 1,
                max_retries + 1,
                attempt_elapsed_s,
                settings.GEMINI_MODEL,
                response_schema.__name__,
                len(redacted_prompt.text),
            )
            return parsed_model, response_dict, input_tokens, output_tokens, latency_ms

        except (ServiceUnavailableException, TypeError):
            # Non-transient errors: do not retry
            raise

        except APIError as api_err:
            status_code = getattr(api_err, "code", None)
            provider_message = api_err.message
            if settings.GEMINI_API_KEY:
                provider_message = provider_message.replace(
                    settings.GEMINI_API_KEY, "[REDACTED_API_KEY]"
                )
            attempt_elapsed_s = time.perf_counter() - attempt_start
            logger.warning(
                "Gemini API error (attempt=%d/%d, elapsed_s=%.2f, timeout_s=%d, model=%s, schema=%s, prompt_chars=%d, code=%s): %s",
                attempt + 1,
                max_retries + 1,
                attempt_elapsed_s,
                settings.AI_TIMEOUT_SECONDS,
                settings.GEMINI_MODEL,
                response_schema.__name__,
                len(redacted_prompt.text),
                status_code,
                provider_message,
            )
            if status_code == 429:
                if attempt < max_retries:
                    time.sleep(0.5 * (2 ** attempt))
                    attempt += 1
                    continue
                raise RateLimitException("Gemini API rate limit or quota exceeded.")

            lower_msg = provider_message.lower()
            is_deadline_error = (
                status_code == 504
                or "deadline" in lower_msg
                or "timed out" in lower_msg
            )
            if is_deadline_error and attempt_elapsed_s > (0.8 * settings.AI_TIMEOUT_SECONDS):
                raise BadGatewayException(
                    f"Gemini request timed out after {attempt + 1} attempt(s): {provider_message}"
                )

            if status_code == 503 or is_deadline_error:
                if attempt < max_retries:
                    time.sleep(0.5 * (2 ** attempt))
                    attempt += 1
                    continue
                if is_deadline_error:
                    raise BadGatewayException(
                        f"Gemini request timed out after {attempt + 1} attempt(s): {provider_message}"
                    )
                raise BadGatewayException(f"Gemini API upstream error ({status_code}).")
            else:
                raise BadGatewayException(f"Gemini API error: {provider_message}")

        except Exception as exc:
            # Handle transient socket/connection errors
            err_str = str(exc).lower()
            safe_message = str(exc)
            if settings.GEMINI_API_KEY:
                safe_message = safe_message.replace(settings.GEMINI_API_KEY, "[REDACTED_API_KEY]")
            if any(term in err_str for term in ("timeout", "timed out", "connection")):
                attempt_elapsed_s = time.perf_counter() - attempt_start
                logger.warning(
                    "Gemini request timeout/connection error (attempt=%d/%d, elapsed_s=%.2f, timeout_s=%d, model=%s, schema=%s, prompt_chars=%d, code=%s): %s",
                    attempt + 1,
                    max_retries + 1,
                    attempt_elapsed_s,
                    settings.AI_TIMEOUT_SECONDS,
                    settings.GEMINI_MODEL,
                    response_schema.__name__,
                    len(redacted_prompt.text),
                    getattr(exc, "code", None),
                    safe_message,
                )
                raise BadGatewayException(f"Gemini request timed out: {safe_message}")
            raise


def _validate_or_repair_response(
    client: genai.Client,
    raw_text: str,
    response_schema: Type[T],
    system_instruction: str,
    on_api_call: Optional[Callable[[], None]] = None,
) -> Tuple[T, Dict[str, Any]]:
    """Validate model output against response_schema, attempting one schema repair if malformed."""
    parse_err_msg = ""
    # Attempt 1: Direct validation
    try:
        data = json.loads(raw_text)
        validated = response_schema.model_validate(data)
        return validated, data
    except (json.JSONDecodeError, ValidationError) as parse_err:
        parse_err_msg = str(parse_err)
        logger.warning("Initial AI response failed schema validation: %s. Attempting repair...", parse_err)

    # Attempt 2: Schema repair prompt
    repair_prompt = (
        "The following JSON payload failed schema validation against the required JSON schema:\n"
        f"```json\n{raw_text}\n```\n"
        f"Error details:\n{parse_err_msg}\n"
        "Please fix the formatting, types, or missing keys and return strictly valid JSON conforming to the schema."
    )
    try:
        repair_config = _build_generate_content_config(
            system_instruction=system_instruction,
            response_schema=response_schema,
            temperature=0.0,
        )
        if on_api_call:
            on_api_call()
        repaired_resp = client.models.generate_content(
            model=settings.GEMINI_MODEL,
            contents=repair_prompt,
            config=repair_config,
        )
        if repaired_resp.text:
            repaired_data = json.loads(repaired_resp.text)
            validated = response_schema.model_validate(repaired_data)
            return validated, repaired_data
    except Exception as repair_fail:
        logger.error("AI output repair attempt failed: %s", repair_fail)

    raise UnprocessableEntityException("AI output failed JSON schema validation and could not be repaired.")
