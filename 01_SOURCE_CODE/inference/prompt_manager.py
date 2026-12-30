"""
DEVFORGE V2 — Prompt Template Manager

Preserves the exact Stage 14B.5 SFT training system prompt and ChatML structure,
validates tokenizer EOS/PAD configuration, and enforces context-length budgets.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


# Exact system prompt used during Stage 14B / 14B.4 / 14B.5 training and Stage 14B.6 evaluation.
# Never modify or inject extra instructions that could distort trained behavior.
DEVFORGE_SYSTEM_PROMPT = (
    "You are DEVFORGE, an expert software systems engineer and precision code specialist. "
    "Provide complete, robust, secure, and production-ready code with concise, accurate explanations."
)

EXPECTED_EOS_TOKEN = "<|im_end|>"
EXPECTED_PAD_TOKEN = "<|endoftext|>"
EXPECTED_IM_START = "<|im_start|>"
DEFAULT_MODEL_MAX_LENGTH = 32768


@dataclass(frozen=True)
class TokenizerValidationResult:
    """Validation report for tokenizer ChatML, EOS, PAD, and length compatibility."""
    compatible: bool
    eos_token: Optional[str]
    eos_token_id: Optional[int]
    pad_token: Optional[str]
    pad_token_id: Optional[int]
    model_max_length: int
    has_chat_template: bool
    warnings: List[str]
    errors: List[str]


@dataclass(frozen=True)
class FormattedPrompt:
    """Rendered ChatML prompt and token budget diagnostics."""
    prompt_text: str
    messages: List[Dict[str, str]]
    system_prompt_preserved: bool
    input_token_count: int
    max_context_tokens: int
    truncated_context: bool


class PromptTemplateManager:
    """Manages exact DEVFORGE ChatML prompt construction and tokenizer validation."""

    def __init__(
        self,
        system_prompt: str = DEVFORGE_SYSTEM_PROMPT,
        max_context_tokens: int = DEFAULT_MODEL_MAX_LENGTH,
    ) -> None:
        if not system_prompt or not system_prompt.strip():
            raise ValueError("system_prompt must not be empty")
        if max_context_tokens < 64:
            raise ValueError("max_context_tokens must be at least 64")
        self.system_prompt = system_prompt
        self.max_context_tokens = max_context_tokens

    def build_messages(
        self,
        user_prompt: str,
        input_context: Optional[str] = None,
        history: Optional[List[Dict[str, str]]] = None,
        system_prompt_override: Optional[str] = None,
    ) -> List[Dict[str, str]]:
        """
        Build structured ChatML messages preserving the exact Stage 14B.5 training system prompt.
        """
        if not user_prompt or not user_prompt.strip():
            raise ValueError("user_prompt must be a non-empty string")

        sys_text = system_prompt_override if system_prompt_override is not None else self.system_prompt
        messages: List[Dict[str, str]] = [{"role": "system", "content": sys_text}]

        if history:
            for turn in history:
                role = turn.get("role", "").strip()
                content = turn.get("content", "")
                if role not in ("user", "assistant"):
                    raise ValueError(f"Unsupported history role: {role!r}")
                messages.append({"role": role, "content": content})

        user_content = user_prompt.strip()
        if input_context and input_context.strip():
            user_content = f"{user_content}\n\nContext:\n{input_context.strip()}"

        messages.append({"role": "user", "content": user_content})
        return messages

    @staticmethod
    def render_chatml_direct(messages: List[Dict[str, str]], add_generation_prompt: bool = True) -> str:
        """Render exact ChatML format matching golden_sft_v2_train.jsonl."""
        parts: List[str] = []
        for msg in messages:
            parts.append(f"<|im_start|>{msg['role']}\n{msg['content']}<|im_end|>")
        if add_generation_prompt:
            parts.append("<|im_start|>assistant\n")
            return "\n".join(parts)
        return "\n".join(parts)

    def format_prompt(
        self,
        user_prompt: str,
        tokenizer: Any = None,
        input_context: Optional[str] = None,
        history: Optional[List[Dict[str, str]]] = None,
        max_new_tokens: int = 1024,
        context_limit_override: Optional[int] = None,
        raise_on_context_overflow: bool = False,
    ) -> FormattedPrompt:
        """
        Render prompt for inference, validate system prompt integrity, and enforce token limits.
        """
        messages = self.build_messages(
            user_prompt=user_prompt,
            input_context=input_context,
            history=history,
        )

        # Prefer tokenizer chat template only if it produces standard ChatML structure
        prompt_text = self.render_chatml_direct(messages, add_generation_prompt=True)
        if tokenizer is not None and getattr(tokenizer, "chat_template", None):
            try:
                templated = tokenizer.apply_chat_template(
                    messages,
                    tokenize=False,
                    add_generation_prompt=True,
                )
                if (
                    EXPECTED_IM_START in templated
                    and EXPECTED_EOS_TOKEN in templated
                    and self.system_prompt in templated
                ):
                    prompt_text = templated
            except Exception:
                # Fall back to exact deterministic ChatML renderer
                prompt_text = self.render_chatml_direct(messages, add_generation_prompt=True)

        tok_limit = context_limit_override or self.max_context_tokens
        if tokenizer is not None and getattr(tokenizer, "model_max_length", None):
            raw_max = int(tokenizer.model_max_length)
            if 64 <= raw_max < tok_limit:
                tok_limit = raw_max

        available_input_tokens = max(32, tok_limit - max(1, max_new_tokens))
        token_count = self.estimate_token_count(prompt_text, tokenizer=tokenizer)
        truncated = False

        if token_count > available_input_tokens:
            if raise_on_context_overflow:
                raise ValueError(
                    f"Prompt exceeds available context window: {token_count} > {available_input_tokens} "
                    f"(limit={tok_limit}, max_new_tokens={max_new_tokens})"
                )
            prompt_text, token_count = self._truncate_prompt_to_budget(
                user_prompt=user_prompt,
                input_context=input_context,
                tokenizer=tokenizer,
                budget_tokens=available_input_tokens,
            )
            truncated = True

        return FormattedPrompt(
            prompt_text=prompt_text,
            messages=messages,
            system_prompt_preserved=(messages[0]["content"] == DEVFORGE_SYSTEM_PROMPT),
            input_token_count=token_count,
            max_context_tokens=tok_limit,
            truncated_context=truncated,
        )

    @staticmethod
    def estimate_token_count(text: str, tokenizer: Any = None) -> int:
        """Count tokens using the loaded tokenizer or a deterministic char heuristic."""
        if tokenizer is not None:
            try:
                encoded = tokenizer(text, add_special_tokens=False)
                input_ids = encoded.get("input_ids", []) if isinstance(encoded, dict) else getattr(encoded, "input_ids", [])
                return len(input_ids)
            except Exception:
                pass
        return max(1, (len(text) + 3) // 4)

    def _truncate_prompt_to_budget(
        self,
        user_prompt: str,
        input_context: Optional[str],
        tokenizer: Any,
        budget_tokens: int,
    ) -> Tuple[str, int]:
        """Truncate user/context payload from the middle/end while keeping system + ChatML framing intact."""
        trimmed_context = input_context
        trimmed_user = user_prompt.strip()

        # First trim optional input_context
        if trimmed_context:
            msgs = self.build_messages(trimmed_user, input_context=None)
            base_text = self.render_chatml_direct(msgs, add_generation_prompt=True)
            base_tokens = self.estimate_token_count(base_text, tokenizer=tokenizer)
            if base_tokens <= budget_tokens:
                # Fit fraction of context if space remains
                remaining = max(0, budget_tokens - base_tokens - 16)
                if remaining > 24:
                    char_cap = remaining * 3
                    msgs = self.build_messages(trimmed_user, input_context=trimmed_context[:char_cap])
                    candidate = self.render_chatml_direct(msgs, add_generation_prompt=True)
                    return candidate, self.estimate_token_count(candidate, tokenizer=tokenizer)
                return base_text, base_tokens

        # Trim user prompt if still over budget
        low, high = 16, len(trimmed_user)
        best_text = self.render_chatml_direct(self.build_messages(trimmed_user[:low]), add_generation_prompt=True)
        while low <= high:
            mid = (low + high) // 2
            candidate_msgs = self.build_messages(trimmed_user[:mid])
            candidate_text = self.render_chatml_direct(candidate_msgs, add_generation_prompt=True)
            count = self.estimate_token_count(candidate_text, tokenizer=tokenizer)
            if count <= budget_tokens:
                best_text = candidate_text
                low = mid + 1
            else:
                high = mid - 1
        return best_text, self.estimate_token_count(best_text, tokenizer=tokenizer)

    def validate_tokenizer(self, tokenizer: Any) -> TokenizerValidationResult:
        """
        Verify tokenizer compatibility with Stage 14B.5 ChatML template, EOS, PAD, and max length.
        """
        warnings: List[str] = []
        errors: List[str] = []

        if tokenizer is None:
            return TokenizerValidationResult(
                compatible=False,
                eos_token=None,
                eos_token_id=None,
                pad_token=None,
                pad_token_id=None,
                model_max_length=0,
                has_chat_template=False,
                warnings=[],
                errors=["Tokenizer is None"],
            )

        eos_token = getattr(tokenizer, "eos_token", None)
        eos_token_id = getattr(tokenizer, "eos_token_id", None)
        pad_token = getattr(tokenizer, "pad_token", None)
        pad_token_id = getattr(tokenizer, "pad_token_id", None)
        model_max_length = int(getattr(tokenizer, "model_max_length", 0) or 0)
        has_chat_template = bool(getattr(tokenizer, "chat_template", None))

        if eos_token != EXPECTED_EOS_TOKEN:
            errors.append(f"Expected eos_token {EXPECTED_EOS_TOKEN!r}, found {eos_token!r}")
        if eos_token_id is None:
            errors.append("tokenizer.eos_token_id must not be None")
        if pad_token is None or pad_token_id is None:
            errors.append("tokenizer.pad_token / pad_token_id must be configured")
        elif pad_token != EXPECTED_PAD_TOKEN:
            warnings.append(f"pad_token is {pad_token!r} (expected {EXPECTED_PAD_TOKEN!r})")
        if eos_token_id is not None and pad_token_id == eos_token_id:
            warnings.append("pad_token_id equals eos_token_id; distinct <|endoftext|> pad token recommended")
        if model_max_length < 1024:
            errors.append(f"tokenizer.model_max_length too small: {model_max_length}")

        # Verify ChatML tokens encode as single special tokens if tokenizer supports encode/convert
        try:
            vocab = tokenizer.get_vocab() if hasattr(tokenizer, "get_vocab") else {}
            if vocab:
                if len(vocab) < 100:
                    errors.append(f"Tokenizer vocabulary unusually small ({len(vocab)} tokens); missing vocab files?")
                if EXPECTED_IM_START not in vocab:
                    errors.append("Tokenizer vocabulary missing <|im_start|> token")
                if EXPECTED_EOS_TOKEN not in vocab:
                    errors.append("Tokenizer vocabulary missing <|im_end|> token")
        except Exception as exc:
            warnings.append(f"Could not inspect tokenizer vocabulary: {exc}")

        if not has_chat_template:
            warnings.append("Tokenizer has no chat_template attribute; direct ChatML renderer will be used")

        return TokenizerValidationResult(
            compatible=(len(errors) == 0),
            eos_token=eos_token,
            eos_token_id=eos_token_id,
            pad_token=pad_token,
            pad_token_id=pad_token_id,
            model_max_length=model_max_length,
            has_chat_template=has_chat_template,
            warnings=warnings,
            errors=errors,
        )
