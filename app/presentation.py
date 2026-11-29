"""Validated public presentation schema. No arbitrary filter expressions accepted."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator


OutputFormat = Literal["9:16", "1:1", "16:9"]
DEFAULT_OUTPUT_FORMAT: OutputFormat = "9:16"
OUTPUT_FORMATS: dict[OutputFormat, tuple[int, int]] = {
    "9:16": (1080, 1920),
    "1:1": (1080, 1080),
    "16:9": (1920, 1080),
}


class Presentation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    framing: Literal["contain", "blur", "crop"] = "contain"
    # Omitting the legacy default keeps earlier render/idempotency hashes stable.
    format: OutputFormat = Field(default=DEFAULT_OUTPUT_FORMAT, exclude_if=lambda value: value == DEFAULT_OUTPUT_FORMAT)
    burn_subtitles: bool = False
    # Script-space font size relative to the 1080 px short side.
    subtitle_font_size: int = Field(default=52, ge=24, le=120, strict=True)
    subtitle_color: str = Field(default="#FFFFFF", min_length=7, max_length=7,
                                pattern=r"^#[0-9a-fA-F]{6}$")
    subtitle_highlight_enabled: bool = Field(default=False, strict=True)
    subtitle_highlight_color: str = Field(default="#FFFF00", min_length=7, max_length=7,
                                          pattern=r"^#[0-9a-fA-F]{6}$")

    subtitle_position: Literal["bottom", "center", "top"] = "bottom"
    subtitle_margin_v: int = Field(default=230, ge=0, le=650, strict=True)
    subtitle_outline: int = Field(default=3, ge=0, le=12, strict=True)
    subtitle_outline_color: str = Field(default="#201510", min_length=7, max_length=7,
                                        pattern=r"^#[0-9a-fA-F]{6}$")
    subtitle_shadow: int = Field(default=1, ge=0, le=8, strict=True)

    crop_x: float = Field(default=0.5, ge=0, le=1, allow_inf_nan=False)
    crop_y: float = Field(default=0.5, ge=0, le=1, allow_inf_nan=False)
    crop_zoom: float = Field(default=1, ge=1, le=3, allow_inf_nan=False)

    @property
    def dimensions(self) -> tuple[int, int]:
        return OUTPUT_FORMATS[self.format]

    @field_validator("subtitle_color", "subtitle_outline_color", "subtitle_highlight_color")
    @classmethod
    def normalize_subtitle_color(cls, value: str) -> str:
        return value.upper()


HIGHLIGHT_DEFAULTS = {key: field.default for key, field in Presentation.model_fields.items()
                      if key.startswith("subtitle_highlight_")}


def separate_highlight(values):
    """Keep legacy readers' strict presentation dictionaries valid on rollback."""
    base = {key: value for key, value in values.items() if key not in HIGHLIGHT_DEFAULTS}
    highlight = {key: values[key] for key, default in HIGHLIGHT_DEFAULTS.items()
                 if key in values and values[key] != default}
    return base, highlight


class Cue(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: float = Field(ge=0, le=60, allow_inf_nan=False)
    end: float = Field(gt=0, le=60, allow_inf_nan=False)
    text: str = Field(min_length=1, max_length=500)


class ExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    options: Presentation = Field(default_factory=Presentation)
    cues: list[Cue] = Field(max_length=400)
