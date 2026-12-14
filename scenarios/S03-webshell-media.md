# Scenario S03: Web shell on the media company's web server

- **Client:** client-b (audiovisual)
- **MITRE ATT&CK:** T1190, T1505.003
- **Objective:** a PHP file appears in an uploads directory and is requested from the Internet.

## Lab steps (isolated network only)
1. On `cb-web01`, host a small intentionally weak upload form (e.g. a known training app such as DVWA in a container).
2. Upload a **harmless** PHP file that only prints a string, then request it in a browser: `/uploads/test.php`.
3. Do not upload real web shells, even in a lab: a harmless file is enough to test the detection logic.

## Expected detections
| Rule | Expected severity |
|---|---|
| 100105 PHP file requested from uploads directory | critical (critical asset) |

## Measurement
Same procedure with `attack-start S03 --client client-b`.

## Result (fill in)
- Detected: | MTTD: | MTTR:
