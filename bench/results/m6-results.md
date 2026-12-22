| Model | Context | Static pass, single-shot → final | Field hallucination | Held-out F1 single-shot | Static repair | + dynamic repair | Zero-hit | Gain | Calls | Tokens | Gen. s |
|---|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5:7b-instruct | No examples, no field list | 0.00 → 0.50 | 0.96 | 0.000 (0.000) | 0.000 (0.214) | 0.000 (0.236) | 0.72 | +0.236 | 3.8 | 890 | 55.6 |
| qwen2.5:7b-instruct | SigmaHQ examples | 0.83 → 0.89 | 0.07 | 0.000 (0.237) | 0.000 (0.259) | 0.000 (0.370) | 0.59 | +0.133 | 2.1 | 500 | 29.6 |
| qwen2.5:7b-instruct | SigmaHQ examples + field dictionary | 0.74 → 0.91 | 0.00 | 0.000 (0.173) | 0.000 (0.260) | 0.000 (0.340) | 0.63 | +0.167 | 2.2 | 588 | 35.7 |
| llama3.1:8b | No examples, no field list | 0.09 → 0.57 | 0.74 | 0.000 (0.021) | 0.000 (0.072) | 0.000 (0.122) | 0.85 | +0.101 | 3.8 | 633 | 52.9 |
| llama3.1:8b | SigmaHQ examples | 0.78 → 0.93 | 0.02 | 0.000 (0.175) | 0.000 (0.230) | 0.000 (0.339) | 0.63 | +0.164 | 2.8 | 708 | 54.9 |
| llama3.1:8b | SigmaHQ examples + field dictionary | 0.83 → 0.96 | 0.00 | 0.000 (0.236) | 0.000 (0.279) | 0.000 (0.314) | 0.63 | +0.078 | 2.5 | 495 | 35.1 |
| qwen2.5-coder:7b | No examples, no field list | 0.15 → 0.80 | 0.85 | 0.000 (0.000) | 0.000 (0.265) | 0.000 (0.343) | 0.63 | +0.343 | 2.9 | 495 | 53.6 |
| qwen2.5-coder:7b | SigmaHQ examples | 0.87 → 1.00 | 0.02 | 0.000 (0.285) | 0.000 (0.363) | 0.000 (0.382) | 0.57 | +0.098 | 1.9 | 407 | 27.9 |
| qwen2.5-coder:7b | SigmaHQ examples + field dictionary | 0.89 → 0.98 | 0.00 | 0.000 (0.298) | 0.000 (0.354) | 0.000 (0.398) | 0.57 | +0.100 | 1.7 | 380 | 25.0 |

Held-out F1 is the median (mean) over 46 generation tasks. Calls, tokens and generation seconds are per rule; gain is the mean held-out F1 of the final rule minus the single-shot rule.
SigmaHQ reference rules on the same split: median F1 1.000 (mean 0.919), zero-hit rate 0.04.
TTP extraction F1 (technique level, held-out reports): llama3.1:8b 0.632.
