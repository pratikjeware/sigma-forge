| Model | Context | Static pass, single-shot → final | Field hallucination | Held-out F1 single-shot | Static repair | + dynamic repair | Zero-hit | Gain | Calls | Tokens | Gen. s |
|---|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5:7b-instruct | No examples, no field list | 0.00 → 0.00 | 0.91 | 0.000 (0.000) | 0.000 (0.000) | 0.000 (0.000) | 1.00 | +0.000 | 3.8 | 977 | 51.6 |
| qwen2.5:7b-instruct | SigmaHQ examples | 0.48 → 0.59 | 0.15 | 0.000 (0.168) | 0.000 (0.211) | 0.000 (0.211) | 0.76 | +0.043 | 2.4 | 586 | 32.1 |
| qwen2.5:7b-instruct | SigmaHQ examples + field dictionary | 0.50 → 0.52 | 0.02 | 0.000 (0.133) | 0.000 (0.133) | 0.000 (0.142) | 0.85 | +0.009 | 2.4 | 612 | 29.6 |
| llama3.1:8b | No examples, no field list | 0.00 → 0.00 | 0.59 | 0.000 (0.000) | 0.000 (0.000) | 0.000 (0.000) | 1.00 | +0.000 | 4.0 | 697 | 610.6 |
| llama3.1:8b | SigmaHQ examples | 0.48 → 0.54 | 0.04 | 0.000 (0.106) | 0.000 (0.106) | 0.000 (0.172) | 0.83 | +0.065 | 2.8 | 496 | 33.5 |
| llama3.1:8b | SigmaHQ examples + field dictionary | 0.63 → 0.74 | 0.00 | 0.000 (0.151) | 0.000 (0.151) | 0.000 (0.234) | 0.76 | +0.084 | 2.7 | 557 | 41.8 |
| qwen2.5-coder:7b | No examples, no field list | 0.07 → 0.24 | 0.74 | 0.000 (0.000) | 0.000 (0.049) | 0.000 (0.049) | 0.93 | +0.049 | 3.4 | 592 | 46.1 |
| qwen2.5-coder:7b | SigmaHQ examples | 0.76 → 0.83 | 0.02 | 0.000 (0.236) | 0.000 (0.236) | 0.000 (0.272) | 0.70 | +0.036 | 1.9 | 396 | 31.2 |
| qwen2.5-coder:7b | SigmaHQ examples + field dictionary | 0.70 → 0.78 | 0.00 | 0.000 (0.170) | 0.000 (0.226) | 0.000 (0.310) | 0.63 | +0.140 | 2.0 | 430 | 31.9 |

Held-out F1 is the median (mean) over 46 generation tasks. Calls, tokens and generation seconds are per rule; gain is the mean held-out F1 of the final rule minus the single-shot rule.
SigmaHQ reference rules on the same split: median F1 1.000 (mean 0.919), zero-hit rate 0.04.
TTP extraction F1 (technique level, held-out reports): llama3.1:8b 0.632.
