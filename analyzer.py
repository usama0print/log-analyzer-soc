#----------------------------------------------------------------------
# we wil start with this mini SOC analyst  project 
# a mini engineering start up, that will allow us to dive  in later into 
# advanced SOC analyst methods and logics,
# what do we want ? 
#    1 ) our project need to read logs.
#    2 ) extract the data
#    3 ) count failed attemps per IP 
#    4 ) detect brute force attempts
#
#-----------------------------------------------------------------------

#let start by building a log parser...

def parse_log_line(line):
    parts = line.split()

    timestamp = parts[0] + " " + parts[1]
    ip = parts[2]
    event = parts[3]
    country = parts[4]

    return {
        "timestamp": timestamp,
        "ip": ip,
        "event": event,
        "country" : country
    }
 # here we started by line spliting each line and label each section 
# we convert raw text into structured data 
# this is parsing >> data extraction >> log normalization


# now we will process all Logs
def process_logs(file_path):
    extracted = []

    with open(file_path, "r")as file:
        for line in file:
            parsed = parse_log_line(line.strip())
            extracted.append(parsed)


    return extracted
# here we open the targer file, we strip ant invisible characters
# we are calling the def parse_log_Line and it will extract structured info
# stores parsed data 1 after the other >> 
# this is how SIEN system works 


# now we  load the logs 
logs = process_logs("LogsV2.txt")
print (logs)

# now let adda a script TO MAKE THIS AN ACTUAL "TOOL" that will detect suspicious activity
failed_attempts = {}

for entry in logs:
    if entry["event"] == 'LOGIN_FAILED':
        ip = entry["ip"]

        if ip not in failed_attempts:
            failed_attempts[ip] = 0 

        failed_attempts[ip] += 1    

# here we simply count failed logins per IP

print("\nSuspicious IPs (possible brute force):\n")

for ip, count in failed_attempts.items():
    if count >= 3:
        print(f"{ip} -> {count} failed login attempts")

# what we built here is a log injection >> event parsing >> 
# authentication failure detection
# brute force pattern detection
# suspicious IP reporting


# this is a foundation of SOC monitoring 
# SIEM detection rules
# intrusive detection
# threat hunting