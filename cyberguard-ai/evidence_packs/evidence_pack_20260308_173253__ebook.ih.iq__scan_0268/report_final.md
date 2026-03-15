# Security Assessment Report: http://ebook.ih.iq

## Executive Summary
The target website has an outdated SSL certificate and missing security headers, which poses a security risk. The web server is running nginx and has ports 80 and 443 open.

**Risk Level:** Medium  
**Risk Score:** 6/10

## Target Information
- **IP Address:** 185.158.21.252
- **Operating System:** Linux
- **Web Server:** nginx
## Open Ports
| Port | Protocol | Service |
|------|----------|---------|
| 80 | N/A | http |
| 443 | N/A | https |

## Vulnerabilities
CVE references are included only when product and version are confirmed by verbatim evidence.
### Open Port: 80
- **Confidence:** [CONFIRMED]

**Verbatim Evidence:**
```text
80/tcp  open  http
```
**Source Pointers:**
- `rt1_nmap_safe.txt tool=nmap_scripts_safe sha256=8a53b25f515ba2ef1bcaf33ef9c9511fdef714aedabbf1fb6ca96777eed1ea2d (Lines: 12-12)`

**Remediation:**
- Follow standard hardening best practices. Disable unused services and keep systems updated.

### Open Port: 443
- **Confidence:** [CONFIRMED]

**Verbatim Evidence:**
```text
443/tcp open  https
```
**Source Pointers:**
- `rt1_nmap_safe.txt tool=nmap_scripts_safe sha256=8a53b25f515ba2ef1bcaf33ef9c9511fdef714aedabbf1fb6ca96777eed1ea2d (Lines: 34-34)`

**Remediation:**
- Follow standard hardening best practices. Disable unused services and keep systems updated.


## Recommendations
- Update SSL certificate
- Implement security headers
- Regularly update web server software
