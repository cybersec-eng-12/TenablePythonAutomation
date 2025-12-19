# TenablePythonAutomation
Library of Scripts that can Automate Tenable Tasks & create CSV reports for stakeholders.

## Tenable Query Automation.py
- This script connects to your Security Center via the TenableSC library in Python.
- Currently it connects via passing your authenticated username & password into Secruity Center.
- *If you have MFA it will prompt you once you input your password.*
- It will output a CSV with relevant information for patches the affective machines & facilitate efficient vulnerability management tracking.

### CSV Layout:

Titles: PC Name, IP Address, Vulnerabilities, Severity, Remdiation Steps, Links to More Information, Technician, Remediation Notes

*If there are multiple vulnerabilities for one machine, they will be displayed underneath the "Vulnerabilities" section,with no value in PC Name or IP address, until all vulnerabilities are listed.*
