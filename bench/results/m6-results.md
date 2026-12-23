| Model | Context | Static pass, single-shot → final | Field hallucination | Held-out F1 single-shot | Static repair | + dynamic repair | Zero-hit | Gain | Calls | Tokens | Gen. s |
|---|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5:7b-instruct | No examples, no field list | 0.00 → 0.50 | 0.96 | 0.000 (0.000) | 0.000 (0.214) | 0.000 (0.258) | 0.70 | +0.258 | 3.8 | 893 | 55.9 |
| qwen2.5:7b-instruct | SigmaHQ examples | 0.70 → 0.87 | 0.07 | 0.000 (0.215) | 0.000 (0.259) | 0.586 (0.510) | 0.43 | +0.295 | 2.2 | 545 | 32.6 |
| qwen2.5:7b-instruct | SigmaHQ examples + field dictionary | 0.63 → 0.91 | 0.00 | 0.000 (0.173) | 0.000 (0.260) | 1.000 (0.595) | 0.37 | +0.421 | 2.3 | 606 | 37.7 |
| llama3.1:8b | No examples, no field list | 0.09 → 0.57 | 0.74 | 0.000 (0.021) | 0.000 (0.072) | 0.000 (0.206) | 0.76 | +0.185 | 3.8 | 633 | 52.9 |
| llama3.1:8b | SigmaHQ examples | 0.72 → 0.91 | 0.02 | 0.000 (0.175) | 0.000 (0.274) | 0.431 (0.491) | 0.48 | +0.316 | 2.8 | 710 | 53.9 |
| llama3.1:8b | SigmaHQ examples + field dictionary | 0.83 → 0.96 | 0.00 | 0.000 (0.279) | 0.000 (0.301) | 0.894 (0.564) | 0.37 | +0.285 | 2.5 | 552 | 35.2 |
| qwen2.5-coder:7b | No examples, no field list | 0.09 → 0.78 | 0.85 | 0.000 (0.000) | 0.000 (0.287) | 0.664 (0.511) | 0.46 | +0.511 | 3.0 | 515 | 54.0 |
| qwen2.5-coder:7b | SigmaHQ examples | 0.65 → 0.96 | 0.02 | 0.000 (0.285) | 0.000 (0.405) | 0.971 (0.608) | 0.35 | +0.323 | 2.1 | 457 | 29.9 |
| qwen2.5-coder:7b | SigmaHQ examples + field dictionary | 0.74 → 1.00 | 0.00 | 0.000 (0.298) | 0.000 (0.396) | 1.000 (0.635) | 0.33 | +0.338 | 1.9 | 402 | 24.5 |

Held-out F1 is the median (mean) over 46 generation tasks. Calls, tokens and generation seconds are per rule; gain is the mean held-out F1 of the final rule minus the single-shot rule.
SigmaHQ reference rules on the same split: median F1 1.000 (mean 0.919), zero-hit rate 0.04.
TTP extraction F1 (technique level, held-out reports): llama3.1:8b 0.632.
