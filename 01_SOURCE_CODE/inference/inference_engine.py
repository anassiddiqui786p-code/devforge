"""
DEVFORGE V2 — Inference Engine

Executes streaming and non-streaming local HuggingFace/PEFT inference and
authorized cloud fallback inference, preserves Stage 14B.5 ChatML formatting,
tracks latency/throughput/RAM/VRAM telemetry, and recovers cleanly on runtime errors.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional

from .config_schema import HardwareMemoryProfile, ModelSpec
from .fallback_controller import FallbackEvent
from .generation_config import GenerationConfig, GenerationConfigManager
from .inference_telemetry import InferenceTelemetry, InferenceTelemetryRecord
from .model_loader import LoadedModelBundle, ModelLoader
from .prompt_manager import EXPECTED_EOS_TOKEN, EXPECTED_PAD_TOKEN, FormattedPrompt, PromptTemplateManager


CloudInferenceHandler = Callable[[ModelSpec, FormattedPrompt, GenerationConfig], str]


@dataclass
class InferenceResult:
    """Structured result returned by non-streaming generation."""
    text: str
    model_key: str
    requested_model_key: str
    base_model: str
    adapter_version: Optional[str]
    adapter_sha256: Optional[str]
    prompt_tokens: int
    generated_tokens: int
    latency_seconds: float
    tokens_per_second: float
    fallback_occurred: bool
    fallback_reason: Optional[str]
    truncated_context: bool
    telemetry_id: str
    verification_status: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class StreamChunk:
    """Single streamed token/text delta or completion marker."""
    text_delta: str
    is_final: bool
    model_key: str
    accumulated_text: Optional[str] = None
    telemetry_id: Optional[str] = None
    latency_seconds: Optional[float] = None


class InferenceEngine:
    """Handles token generation, TextIteratorStreamer streaming, runtime fallback, and telemetry."""

    def __init__(
        self,
        loader: ModelLoader,
        prompt_manager: Optional[PromptTemplateManager] = None,
        generation_manager: Optional[GenerationConfigManager] = None,
        telemetry: Optional[InferenceTelemetry] = None,
        cloud_handler: Optional[CloudInferenceHandler] = None,
    ) -> None:
        self.loader = loader
        self.prompt_manager = prompt_manager or loader.prompt_manager
        self.generation_manager = generation_manager or GenerationConfigManager()
        self.telemetry = telemetry or InferenceTelemetry(log_path=loader.config.telemetry_log_path)
        self.cloud_handler = cloud_handler

    def generate(
        self,
        user_prompt: str,
        *,
        task_id: Optional[str] = None,
        model_key: Optional[str] = None,
        input_context: Optional[str] = None,
        history: Optional[List[Dict[str, str]]] = None,
        preset: str = "coding_default",
        generation_overrides: Optional[Dict[str, Any]] = None,
        allow_fallback: bool = True,
        raise_on_context_overflow: bool = False,
    ) -> InferenceResult:
        """Execute non-streaming inference and emit CEICLE-compatible telemetry."""
        bundle = self.loader.load(model_key=model_key, allow_fallback=allow_fallback)
        snap_before = self.loader.resource_monitor.get_snapshot()
        gen_cfg = self.generation_manager.get_config(
            preset=preset,
            memory_profile=snap_before.active_profile,
            overrides=generation_overrides,
        )
        formatted = self.prompt_manager.format_prompt(
            user_prompt=user_prompt,
            tokenizer=bundle.tokenizer,
            input_context=input_context,
            history=history,
            max_new_tokens=gen_cfg.max_new_tokens,
            context_limit_override=gen_cfg.max_context_tokens,
            raise_on_context_overflow=raise_on_context_overflow,
        )

        start = time.perf_counter()
        active_bundle = bundle
        runtime_fallback_event: Optional[FallbackEvent] = bundle.fallback_event

        try:
            text, gen_tokens = self._run_generation(active_bundle, formatted, gen_cfg)
        except Exception as exc:
            if not allow_fallback:
                self._record_failure_telemetry(
                    task_id=task_id,
                    bundle=active_bundle,
                    formatted=formatted,
                    gen_cfg=gen_cfg,
                    streaming=False,
                    latency_seconds=time.perf_counter() - start,
                    ram_before=snap_before.available_ram_gb,
                    profile=snap_before.active_profile,
                    error=f"{type(exc).__name__}: {exc}",
                )
                raise

            event = self.loader.fallback_controller.decide_after_runtime_failure(
                active_model_key=active_bundle.active_model_key,
                exc=exc,
                is_adapter=active_bundle.spec.is_adapter,
            )
            if event is None:
                self._record_failure_telemetry(
                    task_id=task_id,
                    bundle=active_bundle,
                    formatted=formatted,
                    gen_cfg=gen_cfg,
                    streaming=False,
                    latency_seconds=time.perf_counter() - start,
                    ram_before=snap_before.available_ram_gb,
                    profile=snap_before.active_profile,
                    error=f"{type(exc).__name__}: {exc}",
                )
                raise

            runtime_fallback_event = event
            active_bundle = self.loader.load(
                model_key=event.fallback_target_key,
                allow_fallback=False,
            )
            text, gen_tokens = self._run_generation(active_bundle, formatted, gen_cfg)

        elapsed = max(1e-6, time.perf_counter() - start)
        tps = gen_tokens / elapsed if gen_tokens > 0 else 0.0
        snap_after = self.loader.resource_monitor.get_snapshot()

        tel_rec = InferenceTelemetryRecord(
            task_id=task_id,
            model_id=active_bundle.active_model_key,
            base_model=active_bundle.spec.base_model_name_or_path,
            adapter_version=str(active_bundle.spec.metadata.get("stage")) if active_bundle.is_adapter_active else None,
            adapter_sha256=active_bundle.integrity_report.weights_sha256,
            requested_model_key=active_bundle.requested_model_key,
            active_model_key=active_bundle.active_model_key,
            prompt_sha256=self.telemetry.hash_prompt(formatted.prompt_text),
            prompt_char_len=len(formatted.prompt_text),
            prompt_tokens=formatted.input_token_count,
            system_prompt_preserved=formatted.system_prompt_preserved,
            truncated_context=formatted.truncated_context,
            generation_params=gen_cfg.to_dict(),
            generated_tokens=gen_tokens,
            latency_seconds=round(elapsed, 4),
            tokens_per_second=round(tps, 2),
            streaming=False,
            fallback_occurred=runtime_fallback_event is not None,
            fallback_reason=runtime_fallback_event.reason if runtime_fallback_event else None,
            host_profile=snap_after.active_profile.value,
            ram_available_gb_before=snap_before.available_ram_gb,
            ram_available_gb_after=snap_after.available_ram_gb,
            vram_allocated_gb_after=snap_after.allocated_vram_gb,
            process_rss_mb=snap_after.process_rss_mb,
        )
        self.telemetry.record(tel_rec)

        return InferenceResult(
            text=text,
            model_key=active_bundle.active_model_key,
            requested_model_key=active_bundle.requested_model_key,
            base_model=active_bundle.spec.base_model_name_or_path,
            adapter_version=tel_rec.adapter_version,
            adapter_sha256=tel_rec.adapter_sha256,
            prompt_tokens=formatted.input_token_count,
            generated_tokens=gen_tokens,
            latency_seconds=tel_rec.latency_seconds,
            tokens_per_second=tel_rec.tokens_per_second,
            fallback_occurred=tel_rec.fallback_occurred,
            fallback_reason=tel_rec.fallback_reason,
            truncated_context=formatted.truncated_context,
            telemetry_id=tel_rec.telemetry_id,
            verification_status=tel_rec.verification_status.value,
        )

    def stream_generate(
        self,
        user_prompt: str,
        *,
        task_id: Optional[str] = None,
        model_key: Optional[str] = None,
        input_context: Optional[str] = None,
        history: Optional[List[Dict[str, str]]] = None,
        preset: str = "coding_default",
        generation_overrides: Optional[Dict[str, Any]] = None,
        allow_fallback: bool = True,
        raise_on_context_overflow: bool = False,
    ) -> Iterator[StreamChunk]:
        """
        Stream generated text deltas using Hugging Face TextIteratorStreamer (or cloud delta).
        Emits a final StreamChunk (`is_final=True`) carrying telemetry_id and accumulated text.
        """
        bundle = self.loader.load(model_key=model_key, allow_fallback=allow_fallback)
        snap_before = self.loader.resource_monitor.get_snapshot()
        gen_cfg = self.generation_manager.get_config(
            preset=preset,
            memory_profile=snap_before.active_profile,
            overrides=generation_overrides,
        )
        formatted = self.prompt_manager.format_prompt(
            user_prompt=user_prompt,
            tokenizer=bundle.tokenizer,
            input_context=input_context,
            history=history,
            max_new_tokens=gen_cfg.max_new_tokens,
            context_limit_override=gen_cfg.max_context_tokens,
            raise_on_context_overflow=raise_on_context_overflow,
        )

        start = time.perf_counter()
        chunks: List[str] = []

        if bundle.spec.is_cloud:
            text, gen_tokens = self._run_cloud_generation(bundle.spec, formatted, gen_cfg)
            if text:
                chunks.append(text)
                yield StreamChunk(text_delta=text, is_final=False, model_key=bundle.active_model_key)
        else:
            for delta in self._stream_local_model(bundle, formatted, gen_cfg):
                if delta:
                    chunks.append(delta)
                    yield StreamChunk(text_delta=delta, is_final=False, model_key=bundle.active_model_key)
            full_raw = "".join(chunks)
            full_clean = self._clean_output(full_raw)
            gen_tokens = self.prompt_manager.estimate_token_count(full_clean, tokenizer=bundle.tokenizer)

        accumulated = self._clean_output("".join(chunks))
        elapsed = max(1e-6, time.perf_counter() - start)
        tps = gen_tokens / elapsed if gen_tokens > 0 else 0.0
        snap_after = self.loader.resource_monitor.get_snapshot()

        tel_rec = InferenceTelemetryRecord(
            task_id=task_id,
            model_id=bundle.active_model_key,
            base_model=bundle.spec.base_model_name_or_path,
            adapter_version=str(bundle.spec.metadata.get("stage")) if bundle.is_adapter_active else None,
            adapter_sha256=bundle.integrity_report.weights_sha256,
            requested_model_key=bundle.requested_model_key,
            active_model_key=bundle.active_model_key,
            prompt_sha256=self.telemetry.hash_prompt(formatted.prompt_text),
            prompt_char_len=len(formatted.prompt_text),
            prompt_tokens=formatted.input_token_count,
            system_prompt_preserved=formatted.system_prompt_preserved,
            truncated_context=formatted.truncated_context,
            generation_params=gen_cfg.to_dict(),
            generated_tokens=gen_tokens,
            latency_seconds=round(elapsed, 4),
            tokens_per_second=round(tps, 2),
            streaming=True,
            fallback_occurred=bundle.fallback_event is not None,
            fallback_reason=bundle.fallback_event.reason if bundle.fallback_event else None,
            host_profile=snap_after.active_profile.value,
            ram_available_gb_before=snap_before.available_ram_gb,
            ram_available_gb_after=snap_after.available_ram_gb,
            vram_allocated_gb_after=snap_after.allocated_vram_gb,
            process_rss_mb=snap_after.process_rss_mb,
        )
        self.telemetry.record(tel_rec)

        yield StreamChunk(
            text_delta="",
            is_final=True,
            model_key=bundle.active_model_key,
            accumulated_text=accumulated,
            telemetry_id=tel_rec.telemetry_id,
            latency_seconds=tel_rec.latency_seconds,
        )

    def _run_generation(
        self,
        bundle: LoadedModelBundle,
        formatted: FormattedPrompt,
        gen_cfg: GenerationConfig,
    ) -> tuple[str, int]:
        if bundle.spec.is_cloud:
            return self._run_cloud_generation(bundle.spec, formatted, gen_cfg)

        import torch  # type: ignore

        model = bundle.model
        tokenizer = bundle.tokenizer
        inputs = tokenizer(formatted.prompt_text, return_tensors="pt")
        device = getattr(model, "device", None)
        if device is not None:
            inputs = {k: v.to(device) for k, v in inputs.items()}

        hf_kwargs = gen_cfg.to_hf_generate_kwargs(tokenizer=tokenizer)
        if gen_cfg.seed is not None:
            torch.manual_seed(int(gen_cfg.seed))

        with torch.inference_mode():
            outputs = model.generate(**inputs, **hf_kwargs)

        prompt_len = int(inputs["input_ids"].shape[1])
        gen_ids = outputs[0][prompt_len:]
        decoded = tokenizer.decode(gen_ids, skip_special_tokens=True)
        return self._clean_output(decoded), int(len(gen_ids))

    def _stream_local_model(
        self,
        bundle: LoadedModelBundle,
        formatted: FormattedPrompt,
        gen_cfg: GenerationConfig,
    ) -> Iterator[str]:
        import torch  # type: ignore
        from transformers import TextIteratorStreamer  # type: ignore

        model = bundle.model
        tokenizer = bundle.tokenizer
        inputs = tokenizer(formatted.prompt_text, return_tensors="pt")
        device = getattr(model, "device", None)
        if device is not None:
            inputs = {k: v.to(device) for k, v in inputs.items()}

        streamer = TextIteratorStreamer(
            tokenizer,
            skip_prompt=True,
            skip_special_tokens=True,
        )
        hf_kwargs = gen_cfg.to_hf_generate_kwargs(tokenizer=tokenizer)
        hf_kwargs["streamer"] = streamer

        if gen_cfg.seed is not None:
            torch.manual_seed(int(gen_cfg.seed))

        worker_errors: List[BaseException] = []

        def _worker() -> None:
            try:
                with torch.inference_mode():
                    model.generate(**inputs, **hf_kwargs)
            except BaseException as exc:  # noqa: BLE001
                worker_errors.append(exc)
                streamer.end()

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        try:
            for chunk in streamer:
                yield chunk
        finally:
            thread.join(timeout=5.0)

        if worker_errors:
            raise worker_errors[0]

    def _run_cloud_generation(
        self,
        spec: ModelSpec,
        formatted: FormattedPrompt,
        gen_cfg: GenerationConfig,
    ) -> tuple[str, int]:
        if self.cloud_handler is None:
            raise RuntimeError(
                f"Cloud fallback model {spec.model_key!r} is active, but no authorized cloud_handler was provided."
            )
        text = self.cloud_handler(spec, formatted, gen_cfg)
        cleaned = self._clean_output(text)
        tokens = self.prompt_manager.estimate_token_count(cleaned, tokenizer=None)
        return cleaned, tokens

    @staticmethod
    def _clean_output(text: str) -> str:
        """Trim any residual stop tokens cleanly without altering code indentation."""
        cleaned = text
        for tok in (EXPECTED_EOS_TOKEN, EXPECTED_PAD_TOKEN, "<|im_start|>"):
            if tok in cleaned:
                cleaned = cleaned.split(tok, 1)[0]
        return cleaned.rstrip()

    def _record_failure_telemetry(
        self,
        *,
        task_id: Optional[str],
        bundle: LoadedModelBundle,
        formatted: FormattedPrompt,
        gen_cfg: GenerationConfig,
        streaming: bool,
        latency_seconds: float,
        ram_before: float,
        profile: HardwareMemoryProfile,
        error: str,
    ) -> None:
        snap_after = self.loader.resource_monitor.get_snapshot()
        self.telemetry.record(
            InferenceTelemetryRecord(
                task_id=task_id,
                model_id=bundle.active_model_key,
                base_model=bundle.spec.base_model_name_or_path,
                adapter_version=str(bundle.spec.metadata.get("stage")) if bundle.is_adapter_active else None,
                adapter_sha256=bundle.integrity_report.weights_sha256,
                requested_model_key=bundle.requested_model_key,
                active_model_key=bundle.active_model_key,
                prompt_sha256=self.telemetry.hash_prompt(formatted.prompt_text),
                prompt_char_len=len(formatted.prompt_text),
                prompt_tokens=formatted.input_token_count,
                system_prompt_preserved=formatted.system_prompt_preserved,
                truncated_context=formatted.truncated_context,
                generation_params=gen_cfg.to_dict(),
                generated_tokens=0,
                latency_seconds=round(latency_seconds, 4),
                tokens_per_second=0.0,
                streaming=streaming,
                fallback_occurred=bundle.fallback_event is not None,
                fallback_reason=bundle.fallback_event.reason if bundle.fallback_event else None,
                host_profile=profile.value,
                ram_available_gb_before=ram_before,
                ram_available_gb_after=snap_after.available_ram_gb,
                vram_allocated_gb_after=snap_after.allocated_vram_gb,
                process_rss_mb=snap_after.process_rss_mb,
                error=error,
            )
        )
