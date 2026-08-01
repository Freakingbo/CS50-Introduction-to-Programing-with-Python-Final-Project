# Project’s Title: Access Log Analyzer 
# Name: Abhishek Kirankumar Suthar
# GitHub username: Freakingbo 
# Github url: https://github.com/Freakingbo
# EdX username: AS_2507_4KU9
# City and Country: Surat, Gujrat, India
# Date: 30th July, 2026


import sys, csv, re, pyfiglet
from datetime import datetime
from collections import Counter
from collections import defaultdict

def main():
    heading = pyfiglet.figlet_format("Access Log Analyzer", font="slant")
    print(heading)
    if len(sys.argv) == 1:
        filepath = input('Input Path ("in double quotes"): ').strip().strip('"').strip("'")
        if not filepath:
            sys.exit("No input file path given")
        output_path = input('Output Path ("in double quotes"): ').strip().strip('"').strip("'")
        if not output_path:
            sys.exit("No output file path given")
    elif len(sys.argv) == 2:
        filepath = sys.argv[1]
        output_path = input('Output Path ("in double quotes")').strip().strip('"').strip("'")
        if not output_path:
            sys.exit("No output file path given")
    else:
        filepath = sys.argv[1]
        output_path = sys.argv[2]
 
    valid_entries, malformed_count = load_log_file(filepath)
    stats = aggregate_stats(valid_entries)
    anamolies = detect_anomalies(valid_entries)
    write_report(valid_entries, stats, anamolies ,output_path)

def load_log_file(filepath):
    print("...................LOADING INPUT...................")
    print("...................EXTRACTING LOG...................")
    try:
        valid_entries = []
        malformed_count = 0

        with open(filepath, "r") as log_file:
            for line_number, line in enumerate(log_file, start = 1):
                parsed = parse_log_line(line)
                if parsed is None:
                    malformed_count += 1 
                else:
                    valid_entries.append(parsed)

        return valid_entries, malformed_count
    
    except FileNotFoundError:
        sys.exit(f"file on '{filepath}' not found")


def parse_log_line(line):
    IP_match = r"(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)"
    TIME_match = r"(\[(\d{2})/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/(\d{4}):([01][0-9]|2[0-3]):[0-5]\d:[0-5]\d \+0000\])"
    Method_match = r"[A-Z]+"
    Path_match = r"\S+"
    Status_match = r"([1-5][0-9]{2})"
    Bytes_match = r"(\d+|-)"
    Requester_match = r"\S+|-"
    User_match = r'[^"]*'
    
    match = re.match(rf'(?P<ip>{IP_match}\.{IP_match}\.{IP_match}\.{IP_match}) - - (?P<time>{TIME_match}) "(?P<method>{Method_match}) (?P<path>{Path_match})\s+HTTP/\d\.\d" (?P<status>{Status_match}) (?P<bytes>{Bytes_match}) "(?P<requester>{Requester_match})" "(?P<user>{User_match})"', line)

    if match is None:
        return None

    IP = match.group("ip")
    Time = parse_timestamp(match.group("time"))
    Status_code = match.group("status")
    Bytes = match.group("bytes")
    Method = match.group("method")
    Path = match.group("path")
    Request = match.group("requester")
    User = match.group("user")

    return {
    "ip": IP,
    "timestamp": Time,
    "method": Method,
    "path": Path,
    "status_code": int(Status_code),
    "bytes": 0 if Bytes == "-" else int(Bytes),
    "referrer": Request,
    "user_agent": User
}

        
def parse_timestamp(raw_timestamp):

    raw_timestamp = raw_timestamp.strip("[]")
    date_time_object = datetime.strptime(raw_timestamp, "%d/%b/%Y:%H:%M:%S %z")
    return date_time_object

def aggregate_stats(entries, top_n=10):
    ip_counter = Counter(entry["ip"] for entry in entries)
    path_counter = Counter(entry["path"] for entry in entries)
    status_counter = Counter(f"{str(entry['status_code'])[0]}xx" for entry in entries)
    hourly_counter = Counter(entry["timestamp"].hour for entry in entries)

    return {
        "top_ips": ip_counter.most_common(top_n),
        "top_paths": path_counter.most_common(top_n),
        "status_distribution": dict(status_counter),
        "hourly_counts": dict(hourly_counter),
    }
    

def detect_anomalies(entries, min_requests = 5,rate_threshold = 40.0):
    flagged = set()

    ip_total = defaultdict(int)
    ip_4xx = defaultdict(int)
    for e in entries:
        ip_total[e["ip"]] += 1
        if 400 <= e["status_code"] < 500:
            ip_4xx[e["ip"]] += 1

    for ip, total in ip_total.items():
        if total >= min_requests:
            rate = (ip_4xx[ip] / total)* 100
            if rate >= rate_threshold:
                flagged.add(ip)

    return flagged

def write_report(entries, stats, anomalies, output_path):
    print("...................LOADING OUTPUT...................")
    with open(output_path, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["ip", "timestamp", "method", "path", "status_code", "bytes", "referrer", "suspicious"])
        for entry in entries:
            if entry["ip"] in anomalies:
                suspicious = "yes"
            else:
                suspicious = "no"

            writer.writerow([
                entry["ip"],
                entry["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                entry["method"],
                entry["path"],
                entry["status_code"],
                entry["bytes"],
                entry["referrer"],
                suspicious
            ])
    print("Analyzing Done")
    
if __name__ == "__main__":
    main() 