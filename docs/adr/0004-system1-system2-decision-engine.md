---
status: amended — see correction below
---

# System 1 / System 2 split in DecisionEngine

DecisionEngine needs to answer calibrated yes/no questions during planning (e.g. "is this finding worth revisiting?"). Rather than have one LLM both frame and answer each question, it splits the two: a cloud LLM (System 2) converts the open-ended situation into a precise binary yes/no prompt, and a local model (System 1) answers that prompt with a probability used as the score. We chose this split because phrasing a good binary question requires broad situational reasoning (cloud-LLM strength), while answering a well-posed binary question reliably and cheaply, many times per engagement, is what a small local model is good for and a cloud LLM is expensive for.

**Correction (2026-11-26):** the System 1 side is not yet the calibrated model this ADR implies. "Laya" is the author's intended name for a real, specialized local decision model — planned, not built. `OllayaProvider` is a typo of "Ollama" that currently stands in for Laya by calling a plain Ollama chat model with no calibration; the class's prior docstring describing it as "Laya, a calibrated decision model" overstated what exists today. The cloud-asks/local-answers split itself is real and intentional (see above); what's missing is Laya itself.

## Consequences

The quality of every DecisionEngine judgment currently depends on two LLM calls agreeing on what the question even is, with the "local answer" side being an uncalibrated general-purpose model rather than a model built for this. Building Laya for real (training, calibration, or at minimum a dedicated prompt/temperature profile distinct from `OllamaProvider`'s) is open work, not a drop-in rename.
