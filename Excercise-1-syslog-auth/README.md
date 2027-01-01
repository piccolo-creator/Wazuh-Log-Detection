# Exercise 1: Custom Syslog Decoder & Detection Rules (`gatekeeper`)

## Overview
This solution configures Wazuh Manager (`v4.9.2`) to parse custom authentication logs from the `gatekeeper` daemon on `bastion01` and generate tiered alerts based on login status, source IP trust, and brute-force thresholds.

---

## 1. Custom Decoder (`gatekeeper_decoder.xml`)
- **Parent decoder (`gatekeeper`):** Matches pre-decoded events where `program_name` is `gatekeeper`.
- **Child decoder (`gatekeeper-auth`):** Extracts six fields from the log payload: `login_result`, `auth_type`, `dstuser`, `srcip`, `srcport`, and `auth_method`.

---

## 2. Detection Rules (`gatekeeper_rules.xml`)

| Rule ID | Severity Level | Trigger Condition | Description |
| :--- | :---: | :--- | :--- |
| **100200** | `0` | `decoded_as: gatekeeper` | Base parent rule grouping all `gatekeeper` events. |
| **100201** | `3` | `login_result = Accepted` AND `srcip = 10.20.30.40` | Successful login from the trusted jump host. |
| **100202** | `8` | `login_result = Accepted` AND `srcip != 10.20.30.40` | High-severity alert for successful login from an untrusted IP. |
| **100203** | `5` | `login_result = Failed` | Single failed authentication attempt. |
| **100204** | `10` | `frequency = 5` within `120s` (`if_matched_sid: 100203`, `same_source_ip`) | Brute-force alert triggered after repeated failures from one source IP. |

---

## 3. Verification (`wazuh-logtest`)
All rules were validated using `/var/ossec/bin/wazuh-logtest` against `sample-logs.txt` and `bruteforce-logs.txt`:

1. **Trusted Login (`10.20.30.40`) -> Rule `100201` (Level 3)**
   ![Trusted Login](docs/screenshots/01-trusted-login-100201.png)

2. **Untrusted Login (`198.51.100.7`) -> Rule `100202` (Level 8)**
   ![Untrusted Login](docs/screenshots/02-untrusted-login-100202.png)

3. **Single Failed Login (`203.0.113.45`) -> Rule `100203` (Level 5)**
   ![Failed Login](docs/screenshots/03-failed-login-100203.png)

4. **Brute-Force Sequence (`203.0.113.45`) -> Rule `100204` (Level 10)**
   ![Brute Force](docs/screenshots/04-bruteforce-100204.png)

