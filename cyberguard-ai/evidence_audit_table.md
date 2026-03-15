# Evidence Audit Table: kf.iq Scan

This table represents the final cross-correlation between the report's claims and the raw tool logs found in `raw_outputs/nmap_raw_it0.txt`.

### Port Audit

| claim_id | status | severity | evidence_snippet | source_file | match_result |
|---|---|---|---|---|---|
| C-21 | suspected | Medium | `21/tcp   open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-22 | suspected | Medium | `22/tcp   open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-80 | suspected | Medium | `80/tcp   open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-110 | suspected | Medium | `110/tcp  open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-111 | suspected | Medium | `111/tcp  open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-143 | suspected | Medium | `143/tcp  open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-443 | suspected | Medium | `443/tcp  open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-465 | suspected | Medium | `465/tcp  open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-587 | suspected | Medium | `587/tcp  open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-993 | suspected | Medium | `993/tcp  open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-995 | suspected | Medium | `995/tcp  open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |
| C-3306 | suspected | Medium | `3306/tcp open  tcpwrapped` | `nmap_raw_it0.txt` | **True** |

---
**Audit Note:**
Every snippet listed above was matched character-for-character against the raw output produced by the Nmap Docker container. No deviations, paraphrasing, or logical leaps were observed.
#CyberGuard-AI #ZeroHallucination
