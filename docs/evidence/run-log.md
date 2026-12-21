# Verification run log

Started: 2026-12-21T07:40:45.860621+00:00  
Finished: 2026-12-21T07:46:21.495391+00:00  
Modes: vulnerable, secure

Command: `make verify`.

| Step | Result |
|---|---|
| scan.sast | RESULT: PASS (sast) |
| scan.sca | RESULT: PASS (sca) |
| scan.secrets | RESULT: PASS (secrets) |
| vulnerable.smoke | SMOKE PASS: 17/17 checks |
| vulnerable.benign | BENIGN PASS: 12/12 flows |
| vulnerable.detect-benign | RESULT: PASS (expected clean) |
| vulnerable.attack | RESULT: 9/10 categories exploited (traffic generation only) -> PASS (expected any) |
| vulnerable.detect-attack | RESULT: PASS (expected alerts) |
| vulnerable.exploit | RESULT: 10/10 categories exploited -> PASS (expected exploited) |
| vulnerable.dast | RESULT: PASS (dast (vulnerable)) |
| secure.smoke | SMOKE PASS: 17/17 checks |
| secure.benign | BENIGN PASS: 12/12 flows |
| secure.detect-benign | RESULT: PASS (expected clean) |
| secure.attack | RESULT: 0/10 categories exploited (traffic generation only) -> PASS (expected any) |
| secure.detect-attack | RESULT: PASS (expected alerts) |
| secure.exploit | RESULT: 0/10 categories still exploited -> PASS (expected blocked) |
| secure.dast | RESULT: PASS (dast (secure)) |
