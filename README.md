# NetGap
# PowerShell Network Audit Tool

This is a lightweight PowerShell script to identify (Open Ports, Owning Process and Firewall profile status on Windows Machine.)


The script is used to Highlight risky Ports and summarize findings in an easy to read state , with color coded format
Making it visually appealing.





---



\##  Key Features

\- Detects \*\*listening TCP ports\*\* and maps them to owning processes  



\- Color-coded risk levels (\*\*HIGH / MEDIUM / LOW\*\*) 

&nbsp;

\- Distinguishes \*\*LAN-exposed\*\* vs \*\*localhost-only\*\* ports

&nbsp; 

\- Reports \*\*firewall profile status\*\* (Domain, Private, Public) 

&nbsp;

\- Provides a \*\*summary count\*\* of HIGH / MEDIUM / LOW findings 

&nbsp;

\- Includes a \*\*custom testing mode\*\* (e.g., port `1337` for validation)  



---



\##  Example Output

![Example Output](SS.png)



## How to Run 

	1. Clone or download the repository:
		- Open Powershell
		- cd into the directory named NetGap
		- run the script using .\audit_ports.ps1
		- if permission error occurs run:
			Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass


<h3><span style="color:red; font-weight:bold">⚠ NOTED ⚠</span></h3>
ANYTHING MARKED <span style="color:red; font-weight:bold">HIGH</span> SHOULD BE REVIEWED IMMEDIATELY.
  
		
		

