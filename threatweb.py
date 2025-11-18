import sqlite3
import os
import sys
import subprocess
from datetime import datetime
import time
import re
import json 
from zapv2 import ZAPv2

# --- CONFIGURATION ---
DB_NAME = "threatmap.db"
VERSION = "1.5.4 (Filtered Results)" # Updated version
CREATOR = "Nassem"
OUTPUT_DIR = "threatmap_reports"
ZAP_API_KEY = 'MySecureKey12345' # <-- MUST MATCH THE DAEMON COMMAND
ZAP_PROXY = 'http://127.0.0.1:8080' # Default ZAP API address
AJAX_SPIDER_DURATION = 5 # Duration in minutes

# --- ANSI COLOR CODES  ---
class colors:
    RESET = '\033[0m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    DIM = '\033[2m'

# --- DATABASE & SETUP  ---
def setup_database():
    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)
    conn = sqlite3.connect(DB_NAME) 
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL,
            scanners_used TEXT NOT NULL, scan_date TEXT NOT NULL, status TEXT NOT NULL )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL, type TEXT NOT NULL,
            details TEXT NOT NULL, tool TEXT NOT NULL, risk_level TEXT NOT NULL,
            FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE )
    ''')
    conn.commit()
    conn.close()

# --- HELPER FUNCTIONS  ---
def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def print_header(title):
    print(f"{colors.CYAN}{'='*50}{colors.RESET}")
    print(f"{colors.BOLD}{colors.WHITE}{title.center(50)}{colors.RESET}")
    print(f"{colors.CYAN}{'='*50}{colors.RESET}\n")

def print_separator():
    print(f"{colors.DIM}{'-'*60}{colors.RESET}")


# --- SCANNER & PARSER FUNCTIONS ---

# --- COOKIE PROMPT  ---
def prompt_for_cookie():
    """Asks the user for an authentication cookie string."""
    print_separator()
    print(f"{colors.BOLD}Authentication Settings:{colors.RESET}")
    cookie = input(f"  Enter cookies (or leave blank if none): {colors.GREEN}")
    print(colors.RESET, end="")
    print_separator()
    return cookie

# --- SQLMAP SETTINGS PROMPT  ---
def prompt_sqlmap_settings():
    """Asks the user for custom SQLMap level and risk."""
    print_separator()
    print(f"{colors.BOLD}Custom SQLMap Settings:{colors.RESET}")
    default_level = 1
    default_risk = 1
    
    level_input = input(f"  Enter Level (1-5) [Default: {default_level}]: {colors.GREEN}")
    print(colors.RESET, end="")
    try:
        level = int(level_input)
        if level not in range(1, 6):
            print(f"{colors.YELLOW}[WARN] Invalid level. Using default: {default_level}{colors.RESET}")
            level = default_level
    except ValueError:
        level = default_level
        
    risk_input = input(f"  Enter Risk (1-3) [Default: {default_risk}]: {colors.GREEN}")
    print(colors.RESET, end="")
    try:
        risk = int(risk_input)
        if risk not in range(1, 4):
            print(f"{colors.YELLOW}[WARN] Invalid risk. Using default: {default_risk}{colors.RESET}")
            risk = default_risk
    except ValueError:
        risk = default_risk
        
    print_separator()
    print(f"{colors.DIM}[INFO] Using SQLMap settings: Level={level}, Risk={risk}{colors.RESET}")
    return level, risk

# --- SQLMAP SCAN  ---
def run_sqlmap_scan(url, level, risk, cookie):
    """Runs SQLMap with the provided settings and cookie."""
    print(f"{colors.DIM}[INFO] Starting SQLMap against {url} (Level={level}, Risk={risk})...{colors.RESET}")
    
    command = ["sqlmap", "-u", url, "--batch", f"--level={level}", f"--risk={risk}"]
    if cookie:
        command.append(f"--cookie={cookie}")
        
    try:
        process = subprocess.run(command, capture_output=True, text=True, check=True)
        return process.stdout
    except FileNotFoundError:
        return "[ERROR] sqlmap command not found."
    except subprocess.CalledProcessError as e:
        return f"[ERROR] SQLMap failed. This may be due to a WAF or Login page.\nDetails: {e.stderr}"

def parse_sqlmap_output(output):
    """Parses SQLMap output for vulnerabilities."""
    findings = []
    matches = re.findall(r"parameter '#?\d*\*?(.+?)' is vulnerable", output)
    if matches:
        for param in set(matches):
            findings.append({"type": "SQL Injection", "details": f"Parameter '{param}' seems vulnerable", "tool": "SQLMAP", "risk_level": "High"})
    
    if "is vulnerable to SQL injection" in output and not matches:
         findings.append({"type": "SQL Injection", "details": "A parameter (or the URL itself) is vulnerable", "tool": "SQLMAP", "risk_level": "High"})

    return findings

# --- ZAP API SCAN  ---
def run_zap_scan(url, cookie):
    """Controls ZAP using its API to run an authenticated scan."""
    print(f"{colors.DIM}[INFO] Connecting to OWASP ZAP via API...{colors.RESET}")
    try:
        zap = ZAPv2(apikey=ZAP_API_KEY, proxies={'http': ZAP_PROXY, 'https': ZAP_PROXY})
        
        print(f"{colors.DIM}[INFO] ZAP starting a new, clean session...{colors.RESET}")
        zap.core.new_session(name="threatmap-session", overwrite=True)
        
        context_name = "auth_context" 
        context_id = None
        
        if cookie:
            print(f"{colors.DIM}[INFO] ZAP: Setting up authenticated context...{colors.RESET}")
            context_id = zap.context.new_context(context_name)
            zap.context.include_in_context(context_name, re.escape(url) + '.*')
            
            try:
                default_path = os.path.expanduser('~/.ZAP/scripts/scripts/httpsender/AddHeader.js')
                if not os.path.exists(default_path):
                     default_path = "/zap/scripts/httpsender/AddHeader.js" 
                
                zap.script.load(
                    'AddHeader.js', 
                    'httpsender', 
                    'Oracle Nashorn', 
                    default_path,
                    'AddHeader script for auth'
                )
            except Exception as e:
                if 'already exists' not in str(e) and 'Load' not in str(e):
                    print(f"{colors.YELLOW}[WARN] ZAP: Could not load AddHeader script. {e}{colors.RESET}")
            
            zap.script.enable('AddHeader.js')
            zap.httpsenders.set_header('AddHeader.js', 'Cookie', cookie)
        
        print(f"{colors.DIM}[INFO] ZAP Traditional Spider starting on {url}...{colors.RESET}")
        scanID = zap.spider.scan(url, contextname=context_name if cookie else None) 
        while int(zap.spider.status(scanID)) < 100:
            print(f"{colors.DIM}    -> Traditional Spider progress: {zap.spider.status(scanID)}%{colors.RESET}", end='\r')
            time.sleep(1)
        print(f"\n{colors.DIM}[INFO] ZAP Traditional Spider finished.{colors.RESET}")

        print(f"{colors.DIM}[INFO] ZAP AJAX Spider starting on {url}... (This will run for {AJAX_SPIDER_DURATION} minute(s)){colors.RESET}")
        scanID = zap.ajaxSpider.scan(url, contextname=context_name if cookie else None) 
        
        start_time = time.time()
        duration_sec = AJAX_SPIDER_DURATION * 60
        while (time.time() - start_time) < duration_sec:
            print(f"{colors.DIM}    -> AJAX Spider running... {int(time.time() - start_time)}s / {duration_sec}s{colors.RESET}", end='\r')
            time.sleep(1)
        zap.ajaxSpider.stop()
        print(f"\n{colors.DIM}[INFO] ZAP AJAX Spider finished.{colors.RESET}")

        print(f"{colors.DIM}[INFO] ZAP Active Scan starting on {url}... (This may take a long time){colors.RESET}")
        scanID = zap.ascan.scan(url, contextid=context_id)
        while int(zap.ascan.status(scanID)) < 100:
            print(f"{colors.DIM}    -> Active Scan progress: {zap.ascan.status(scanID)}%{colors.RESET}", end='\r')
            time.sleep(5) 
            
        print(f"\n{colors.DIM}[INFO] ZAP Active Scan finished.{colors.RESET}")
        
        if cookie:
            zap.script.disable('AddHeader.js')
            zap.httpsenders.remove_header('AddHeader.js', 'Cookie')

        print(f"{colors.DIM}[INFO] ZAP fetching all alerts...{colors.RESET}")
        return zap.core.alerts()

    except Exception as e:
        return f"[ERROR] Could not connect to ZAP API. Is it running in daemon mode?\nError: {e}"

# --- ZAP PARSER  ---
def parse_zap_output(alerts):
    """Parses ZAP alerts, mapping risk levels correctly."""
    findings = []
    
    risk_map = {
        'High': 'High',
        'Medium': 'Medium',
        'Low': 'Low',
        'Informational': 'Info'
    }
    
    for alert in alerts:
        details = f"Parameter '{alert.get('param')}' affected."
        if 'url' in alert:
            details += f" URL: {alert.get('url')}"
        
        risk_level = risk_map.get(alert.get('risk'), 'Info')
            
        findings.append({
            "type": alert.get('name'),
            "details": details, 
            "tool": "ZAP",
            "risk_level": risk_level
        })
    return findings

# --- WAPITI SCAN  ---
def run_wapiti_scan(url, cookie):
    """Runs Wapiti with the provided cookie."""
    print(f"{colors.DIM}[INFO] Starting Wapiti against {url}...{colors.RESET}")
    report_filename = os.path.join(OUTPUT_DIR, f"wapiti_report_{int(time.time())}.json")
    
    command = ["wapiti", "-u", url, "-f", "json", "-o", report_filename, "--scope", "url"]
    if cookie:
        command.append(f"--cookie={cookie}")
        
    try:
        subprocess.run(command, capture_output=True, text=True, check=True)
        if os.path.exists(report_filename):
            with open(report_filename, 'r') as f:
                try:
                    return json.load(f)
                except json.JSONDecodeError:
                    return "[ERROR] Wapiti created a report, but it was invalid JSON."
        else:
            return "[ERROR] Wapiti report not created."
    except FileNotFoundError:
        return "[ERROR] wapiti command not found."
    except subprocess.CalledProcessError as e:
        return f"[ERROR] Wapiti failed:\n{e.stderr}"

# --- WAPITI PARSER  ---
def parse_wapiti_output(data):
    """Parses Wapiti JSON, forcing critical risks to High."""
    findings = []
    if not isinstance(data, dict):
        return []

    risk_map = {
        "High": "High",
        "Medium": "Medium",
        "Low": "Low"
    }

    vulnerabilities = data.get("vulnerabilities", {})
    for category, entries in vulnerabilities.items():
        if entries: 
            for entry in entries:
                risk = risk_map.get(entry.get("level"), "Info")
                
                if "SQL Injection" in category or "Cross Site Scripting" in category:
                    risk = "High"
                
                findings.append({
                    "type": category,
                    "details": f"{entry.get('info', 'No details')}",
                    "tool": "WAPITI",
                    "risk_level": risk
                })
    return findings


# --- CORE LOGIC  ---
def run_scan(scanner_choice, url):
    """Main function to orchestrate the scans."""
    findings = []
    scanners_run = []
    
    cookie = prompt_for_cookie()
    
    sqlmap_level = 1
    sqlmap_risk = 1
    
    if scanner_choice == '4': # All Scanner
        choices_to_run = ['1', '2', '3']
        sqlmap_level, sqlmap_risk = 1, 1 
    elif scanner_choice == '1': # SQLMap only
        choices_to_run = ['1']
        sqlmap_level, sqlmap_risk = prompt_sqlmap_settings() 
    else: # ZAP or Wapiti only
        choices_to_run = [scanner_choice]
    
    scanner_map = {
        '1': ("SQLMAP", run_sqlmap_scan, parse_sqlmap_output),
        '2': ("OWASP ZAP", run_zap_scan, parse_zap_output),
        '3': ("Wapiti", run_wapiti_scan, parse_wapiti_output),
    }
    
    for choice in choices_to_run:
        name, run_func, parse_func = scanner_map[choice]
        scanners_run.append(name)
        
        try:
            if name == "SQLMAP":
                output = run_func(url, sqlmap_level, sqlmap_risk, cookie)
            else:
                output = run_func(url, cookie)
        except Exception as e:
            output = f"[ERROR] An unexpected error occurred in {name}: {e}"
            
        if isinstance(output, str) and output.startswith("[ERROR]"):
            print(f"{colors.RED}{output}{colors.RESET}")
            findings.append({"type": "Scanner Error", "details": output, "tool": name, "risk_level": "Info"})
        else:
            findings.extend(parse_func(output))

    scanner_display_name = "ALL" if scanner_choice == '4' else scanners_run[0]
    scan_info = {"url": url, "scanners_used": scanner_display_name, "scan_date": datetime.now().strftime("%Y-%m-%d"), "status": "Completed"}
    save_scan_to_db(scan_info, findings)
    display_scan_results(scan_info, findings) # Pass the *full* list of findings

# --- DATABASE INTERACTION  ---
def save_scan_to_db(scan_info, findings):
    conn = sqlite3.connect(DB_NAME) 
    cursor = conn.cursor()
    cursor.execute("INSERT INTO scans (url, scanners_used, scan_date, status) VALUES (?, ?, ?, ?)",
                   (scan_info['url'], scan_info['scanners_used'], scan_info['scan_date'], scan_info['status']))
    scan_id = cursor.lastrowid
    for finding in findings:
        cursor.execute("INSERT INTO vulnerabilities (scan_id, type, details, tool, risk_level) VALUES (?, ?, ?, ?, ?)",
                       (scan_id, finding['type'], finding['details'], finding['tool'], finding['risk_level']))
    conn.commit()
    conn.close()

def get_scan_history():
    conn = sqlite3.connect(DB_NAME) 
    cursor = conn.cursor()
    cursor.execute("SELECT id, url, scanners_used, scan_date, status FROM scans ORDER BY id DESC")
    history = cursor.fetchall()
    conn.close()
    return history

def get_scan_details(scan_id):
    conn = sqlite3.connect(DB_NAME) 
    cursor = conn.cursor()
    cursor.execute("SELECT url, scanners_used, scan_date, status FROM scans WHERE id = ?", (scan_id,))
    scan_info_tuple = cursor.fetchone()
    if not scan_info_tuple: return None, []
    scan_info = {"url": scan_info_tuple[0], "scanners_used": scan_info_tuple[1], "scan_date": scan_info_tuple[2]}
    cursor.execute("SELECT type, details, tool, risk_level FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
    findings_tuples = cursor.fetchall()
    findings = [{"type": f[0], "details": f[1], "tool": f[2], "risk_level": f[3]} for f in findings_tuples]
    conn.close()
    return scan_info, findings

def delete_history():
    conn = sqlite3.connect(DB_NAME) 
    cursor = conn.cursor()
    cursor.execute("DELETE FROM scans")
    cursor.execute("DELETE FROM sqlite_sequence WHERE name IN ('scans', 'vulnerabilities')")
    conn.commit()
    conn.close()
    print(f"\n{colors.YELLOW}Scan history has been deleted.{colors.RESET}")
    time.sleep(2)

# --- UI DISPLAY FUNCTIONS ---
def display_scan_results(scan_info, findings):
    """Displays the final scan results, filtering out 'Info' level."""
    clear_screen()
    print_header("SCAN RESULTS")
    print(f"{colors.BOLD}Target URL:{colors.RESET} {scan_info['url']}")
    print(f"{colors.BOLD}Scanner Used:{colors.RESET} {scan_info['scanners_used']}")
    print(f"{colors.BOLD}Date:{colors.RESET} {scan_info['scan_date']}")
    print_separator()
    print(f"\n{colors.BOLD}Findings (High, Medium, & Low):{colors.RESET}")
    
    # --- NEW: Filter out 'Info' findings ---
    vulnerabilities = [f for f in findings if f['risk_level'] != 'Info']
    info_count = len(findings) - len(vulnerabilities)
    # --- END NEW ---

    if not vulnerabilities: # Check the filtered list
        print(f"{colors.GREEN}  No vulnerabilities (High, Medium, Low) found.{colors.RESET}")
    else:
        risk_colors = {"High": colors.RED, "Medium": colors.YELLOW, "Low": colors.GREEN}
        for f in vulnerabilities: # Loop over the filtered list
            risk_color = risk_colors.get(f['risk_level'], colors.WHITE)
            print(f"\n{colors.BOLD}[+]{colors.RESET} {colors.WHITE}{f['type']}:{colors.RESET}")
            print(f"    - {f['details']} ({f['tool']})")
            print(f"    - {colors.BOLD}Risk Level:{colors.RESET} {risk_color}{f['risk_level']}{colors.RESET}")
    
    print_separator()
    
    # --- NEW: Calculate stats from the *original* findings list ---
    high = len([f for f in findings if f['risk_level'] == 'High'])
    medium = len([f for f in findings if f['risk_level'] == 'Medium'])
    low = len([f for f in findings if f['risk_level'] == 'Low'])
    
    print(f"\n{colors.BOLD}Summary Report:{colors.RESET}")
    print(f"Total Vulnerabilities (H/M/L): {colors.BOLD}{len(vulnerabilities)}{colors.RESET}")
    print(f"  {colors.RED}High: {high}{colors.RESET} | {colors.YELLOW}Medium: {medium}{colors.RESET} | {colors.GREEN}Low: {low}{colors.RESET}")
    print(f"  {colors.CYAN}Informational Findings (Filtered): {info_count}{colors.RESET}") # Show Info count
    # --- END NEW ---
    
    print_separator()
    print(f"\n{colors.BOLD}Options:{colors.RESET}")
    print("[B] Back to Menu")
    print("[E] Exit")
    while True:
        choice = input(f"\nEnter your selection: {colors.GREEN}").lower()
        print(colors.RESET, end="")
        if choice == 'b': return
        elif choice == 'e': sys.exit(0)
        else: print(f"{colors.RED}Invalid option. Please try again.{colors.RESET}")

def display_history():
    """Displays the scan history menu."""
    clear_screen()
    print_header("HISTORY PAGE")
    print(f"{colors.BOLD}Scan History (Most Recent First):{colors.RESET}\n")
    history = get_scan_history()
    if not history: print("  No scan history found.")
    else:
        for item in history:
            print(f" {colors.BOLD}{item[0]}. URL:{colors.RESET} {item[1]}")
            print(f"    {colors.GREEN}Scanner:{colors.RESET} {item[2]}")
            print(f"    {colors.CYAN}Date:{colors.RESET} {item[3]} | {colors.BOLD}Status:{colors.RESET} {item[4]}")
            print_separator()
    print(f"\n{colors.BOLD}Options:{colors.RESET}")
    print("[V] View Detailed Results")
    print("[D] Delete History")
    print("[E] Exit to Main Menu")
    while True:
        choice = input(f"\nEnter your selection: {colors.GREEN}").lower()
        print(colors.RESET, end="")
        if choice == 'v':
            try:
                scan_id = int(input(f"Enter Scan ID to view details: {colors.GREEN}"))
                print(colors.RESET, end="")
                scan_info, findings = get_scan_details(scan_id)
                if scan_info:
                    display_scan_results(scan_info, findings) # This will now be filtered
                    return
                else: print(f"{colors.RED}Invalid Scan ID.{colors.RESET}")
            except ValueError: print(f"{colors.RED}Please enter a valid number.{colors.RESET}")
        elif choice == 'd':
            confirm = input(f"{colors.YELLOW}Are you sure? (y/n): {colors.RESET}").lower()
            if confirm == 'y': delete_history()
            return
        elif choice == 'e': return
        else: print(f"{colors.RED}Invalid option. Please try again.{colors.RESET}")

# --- MAIN MENU  ---
def main_menu():
    clear_screen()
    print(f"Welcome to 'THREATWEB'")
    print(f"{colors.BOLD}{colors.WHITE}")
    print(r"""
_________          _______  _______  _______ _________          _______  ______  
\__   __/|\     /|(  ____ )(  ____ \(  ___  )\__   __/|\     /|(  ____ \(  ___ \ 
   ) (   | )   ( || (    )|| (    \/| (   ) |   ) (   | )   ( || (    \/| (   ) )
   | |   | (___) || (____)|| (__    | (___) |   | |   | | _ | || (__    | (__/ / 
   | |   |  ___  ||     __)|  __)   |  ___  |   | |   | |( )| ||  __)   |  __ (  
   | |   | (   ) || (\ (   | (      | (   ) |   | |   | || || || (      | (  \ \ 
   | |   | )   ( || ) \ \__| (____/\| )   ( |   | |   | () () || (____/\| )___) )
   )_(   |/     \||/   \__/(_______/|/     \|   )_(   (_______)(_______/|/ \___/ 
                                                                                 
    """)
    print(f"{colors.RESET}")
    print(f"Created by: {CREATOR}")
    print(f"Version: {VERSION}\n")
    print_separator()
    print(f"\nPlease choose your scanner below:")
    print("1- SQLMAP (Custom Settings)") 
    print("2- OWASP Zap")
    print("3- Wapiti")
    print("4- All Scanner (Default Settings)") 
    print("5- History")
    print("E- Exit")
    print_separator()
    choice = input(f"Enter your selection: {colors.GREEN}")
    print(colors.RESET, end="")
    return choice

# --- MAIN EXECUTION  ---
if __name__ == "__main__":
    setup_database()
    while True:
        choice = main_menu()
        if choice in ['1', '2', '3', '4']:
            url = input(f"Insert URL: {colors.GREEN}")
            print(colors.RESET, end="")
            if not (url.startswith("http://") or url.startswith("https"
                                                             "://")):
                print(f"{colors.RED}Invalid URL. Please include http:// or https://{colors.RESET}")
                time.sleep(2)
                continue
            run_scan(choice, url)
        elif choice == '5':
            display_history()
        elif choice.lower() == 'e':
            print("Exiting ThreatWeb. Goodbye!") 
            sys.exit(0)
        else:
            print(f"{colors.RED}Invalid selection, please try again.{colors.RESET}")
            time.sleep(1)
