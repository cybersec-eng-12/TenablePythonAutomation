from tenable.sc import TenableSC
from getpass import getpass
from sys import exit
import csv
from datetime import date

# Function to remove Strings in front of asset names
def removeUncessaryChars(string_to_remove):
    if "UNKNOWN" in string_to_remove:
        return str(string_to_remove).replace("UNKNOWN\\", "")
    else:
        return str(string_to_remove).replace("DOMAIN_NAME\\", "")   

# Create Tenable Session with Security Center
sc = TenableSC(url='https://URL_TO_YOUR_SECURITY_CENTER/')

#Obtain Username/Password from user running the program
usrname = input("Enter your username: ")
psswd = getpass("Enter your password: ")

#Start Authenticated Session
try:
    sc.login(usrname, psswd)

except:
    print("Login Failed; Terminating Script Execution.")
    exit(1)


#Input desired querey ID for what you want to create a report of. 
#This can be found in SecurityCenter
vpr_vulns = sc.analysis.vulns(query_id = 10000)

#Set Variables for Information we want to Save
vuln_dict = dict(list())

for vuln_obj in vpr_vulns:
    #Pulling Information from Query We Want to Display
    comp_name = vuln_obj['netbiosName']
    ip_address = vuln_obj['ip']
    vulnerability_description = vuln_obj['pluginName']
    severity_type = vuln_obj['severity']['name']
    solution_notes = vuln_obj['solution']
    see_also = vuln_obj['seeAlso']

    #Creates Dictionary of (DNS Name, IP Address) & Vulnerability Info for each Vulnerability
    if (comp_name, ip_address) in vuln_dict.keys():
        vuln_dict[(comp_name, ip_address)].append([vulnerability_description, severity_type, solution_notes, see_also])
    else:
        vuln_dict[(comp_name, ip_address)] = [[vulnerability_description, severity_type, solution_notes, see_also]]

#End Authenticated Tenable Session
sc.logout()

# Define CSV headers
headers = [
    'PC Name', 
    'IP Address', 
    'Vulnerabilities', 
    'Severity', 
    'Remediation Steps', 
    'Links to More Information',
    'Technician', 
    'Remediation Notes'
]

# Create Data List to format & put in CSV writable format
data = []

for vulnkey in vuln_dict.keys():
    first_pass = True
    for vuln_info_list in vuln_dict[vulnkey]:
        if first_pass == True:
            vuln_info_list.insert(0, removeUncessaryChars(vulnkey[0]))
            vuln_info_list.insert(1, vulnkey[1])
            first_pass = False
        else:
            vuln_info_list.insert(0, "")
            vuln_info_list.insert(1, "")
        data.append(vuln_info_list)

# Desired Data layout
# data = [
#     ['DOMAIN_NAME\\MACHINE-NAME', 'IP_ADDRESS', 'Oracle VM VirtualBox (April 2024 CPU)', 'Medium', 'Apply the appropriate patch according to the April 2024 Oracle Critical Patch Update advisory.', 'https://www.oracle.com/docs/tech/security-alerts/cpuapr2024csaf.json\nhttps://www.oracle.com/security-alerts/cpuapr2024.html']
# ]

# Get Current date and format as "DD/MM/YYYY" to name CSV File
current_date = date.today().strftime("%d-%m-%Y")

# Write to CSV File
with open(f'{current_date}_vulns.csv', 'w', newline='', encoding='utf-8') as vulncsv:
    writer = csv.writer(vulncsv)
    
    # Write headers
    writer.writerow(headers)
    
    # Write data rows
    writer.writerows(data)

print("CSV file created successfully!")

