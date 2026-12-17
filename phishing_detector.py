
import csv
import ipaddress
import re
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit, unquote


# ==========================================================
#                 PHISHING URL DETECTOR PRO
# ==========================================================

APP_NAME = "PHISHING URL DETECTOR PRO"
VERSION = "2.0"

REPORT_DIR = Path("reports")


class Colors:
    RESET = "\033[0m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    BLUE = "\033[94m"
    BOLD = "\033[1m"
    WHITE = "\033[97m"


class PhishingURLDetector:

    def __init__(self):
        self.history = []

        self.suspicious_keywords = [
            "login", "signin", "verify", "verification",
            "account", "password", "credential", "secure",
            "update", "confirm", "banking", "wallet",
            "authenticate", "recover", "reset", "payment"
        ]

        self.suspicious_extensions = [
            ".exe", ".scr", ".apk", ".bat",
            ".cmd", ".msi", ".ps1"
        ]

    def analyze_url(self, original_url):

        url = original_url.strip()

        result = {
            "timestamp": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            "url": url,
            "valid": False,
            "domain": "Unknown",
            "protocol": "Unknown",
            "ip_address": False,
            "risk_score": 0,
            "risk_level": "INVALID",
            "findings": []
        }

        if not url:
            result["findings"].append(
                "Empty URL provided"
            )
            return result

        if any(ord(char) < 32 or char.isspace() for char in url):
            result["findings"].append(
                "URL contains whitespace or control characters"
            )
            return result

        # Prepare URL for parsing
        parse_url = url if "://" in url else "http://" + url

        try:
            parsed = urlsplit(parse_url)
            hostname = parsed.hostname

            # Validate scheme
            if parsed.scheme.lower() not in ("http", "https"):
                result["findings"].append(
                    "Unsupported URL protocol"
                )
                return result

            if not hostname:
                result["findings"].append(
                    "Hostname not found"
                )
                return result

            # Validate port
            _ = parsed.port

            # Normalize domain
            try:
                normalized_host = hostname.encode(
                    "idna"
                ).decode("ascii").lower()
            except UnicodeError:
                result["findings"].append(
                    "Invalid internationalized domain"
                )
                return result

            # Validate hostname
            try:
                ipaddress.ip_address(normalized_host)
                is_ip = True
            except ValueError:
                is_ip = False

                if len(normalized_host) > 253:
                    raise ValueError("Hostname too long")

                labels = normalized_host.rstrip(".").split(".")

                if len(labels) < 2:
                    raise ValueError("Incomplete domain")

                for label in labels:
                    if (
                        not label
                        or len(label) > 63
                        or not re.fullmatch(
                            r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                            label
                        )
                    ):
                        raise ValueError("Invalid domain format")

        except ValueError as error:
            result["findings"].append(
                f"URL validation failed: {error}"
            )
            return result

        result["valid"] = True
        result["domain"] = normalized_host
        result["protocol"] = parsed.scheme.upper()
        result["ip_address"] = is_ip

        score = 0
        findings = []

        def add_finding(message, points, severity="MEDIUM"):
            nonlocal score

            score += points

            findings.append({
                "issue": message,
                "points": points,
                "severity": severity
            })

        # 1. Protocol analysis
        if parsed.scheme.lower() == "http":
            add_finding(
                "Unencrypted HTTP connection",
                10,
                "LOW"
            )

        # 2. IP address detection
        if is_ip:
            add_finding(
                "URL uses an IP address instead of a domain",
                25,
                "HIGH"
            )

        # 3. Suspicious keywords
        decoded_url = unquote(url).lower()

        matched = [
            word for word in self.suspicious_keywords
            if re.search(
                r"(?<![a-z0-9])" + re.escape(word) +
                r"(?![a-z0-9])",
                decoded_url
            )
        ]

        if matched:
            add_finding(
                "Suspicious keywords: " + ", ".join(matched),
                min(25, len(matched) * 5),
                "MEDIUM"
            )

             # 4. URL length
        if len(url) > 200:
            add_finding(
                "Extremely long URL",
                10,
                "MEDIUM"
            )
        elif len(url) > 100:
            add_finding(
                "Unusually long URL",
                10,
                "LOW"
            )

        # 5. Embedded credentials
        if parsed.username is not None or parsed.password is not None:
            add_finding(
                "Embedded credentials detected",
                20,
                "HIGH"
            )

        # 6. Excessive subdomains
        if not is_ip and len(normalized_host.split(".")) > 4:
            add_finding(
                "Excessive number of subdomains",
                15,
                "MEDIUM"
            )

        # 7. Punycode domain
        if "xn--" in normalized_host:
            add_finding(
                "Internationalized/Punycode domain detected",
                15,
                "MEDIUM"
            )

        # 8. Hyphen in hostname
        if not is_ip and "-" in normalized_host:
            add_finding(
                "Hyphen found in hostname",
                5,
                "LOW"
            )

        # 9. Suspicious file extensions
        path = parsed.path.lower()

        if any(path.endswith(ext) for ext in self.suspicious_extensions):
            add_finding(
                "Potentially dangerous file extension",
                20,
                "HIGH"
            )

        # 10. Excessive URL encoding
        if url.count("%") > 3:
            add_finding(
                "Excessive URL encoding",
                10,
                "MEDIUM"
            )

        # 11. Unusual number of dots in URL
        if url.count(".") > 8:
            add_finding(
                "Unusually high number of dots",
                10,
                "MEDIUM"
            )

        # Final risk calculation
        score = min(score, 100)

        if score >= 60:
            risk_level = "HIGH RISK"
        elif score >= 30:
            risk_level = "SUSPICIOUS"
        else:
            risk_level = "LOW RISK"

        result["risk_score"] = score
        result["risk_level"] = risk_level
        result["findings"] = findings

        if not findings:
            result["findings"] = [{
                "issue": "No suspicious indicators detected",
                "points": 0,
                "severity": "INFO"
            }]

        self.history.append(result)

        return result

    # ======================================================
    #                    DISPLAY RESULT
    # ======================================================

    def display_result(self, result):

        C = Colors

        print("\n" + C.CYAN + "=" * 65 + C.RESET)
        print(C.BOLD + "                 URL ANALYSIS REPORT" + C.RESET)
        print(C.CYAN + "=" * 65 + C.RESET)

        print(f" Timestamp    : {result['timestamp']}")
        print(f" URL          : {result['url']}")
        print(f" Validity     : {result['valid']}")
        print(f" Domain       : {result['domain']}")
        print(f" Protocol     : {result['protocol']}")
        print(f" IP Based URL : {result['ip_address']}")

        print("\n" + C.BLUE + "-" * 65 + C.RESET)

        score = result["risk_score"]
        level = result["risk_level"]

        color = (
            C.RED if score >= 60
            else C.YELLOW if score >= 30
            else C.GREEN
        )

        print(C.BOLD + " SECURITY ASSESSMENT" + C.RESET)
        print(f" Risk Score   : {color}{score}/100{C.RESET}")
        print(f" Risk Level   : {color}{C.BOLD}{level}{C.RESET}")

        print("\n" + C.BLUE + "-" * 65 + C.RESET)
        print(C.BOLD + " DETECTION FINDINGS" + C.RESET)

        for index, finding in enumerate(
            result["findings"], 1
        ):
            severity = finding["severity"]

            severity_color = (
                C.RED if severity == "HIGH"
                else C.YELLOW if severity == "MEDIUM"
                else C.CYAN if severity == "LOW"
                else C.GREEN
            )

            print(
                f" {index:02d}. {finding['issue']}"
                f" [{severity_color}{severity}{C.RESET}]"
                f" [+{finding['points']}]"
            )

        print(C.CYAN + "=" * 65 + C.RESET)
        print(C.YELLOW +
              " NOTE: Heuristic results are not proof of safety." +
              C.RESET)

    # ======================================================
    #                     CSV EXPORT
    # ======================================================

    def export_report(self):

        if not self.history:
            print(
                Colors.YELLOW +
                "\nNo scan history available." +
                Colors.RESET
            )
            return

        REPORT_DIR.mkdir(exist_ok=True)

        filename = (
            "scan_report_" +
            datetime.now().strftime("%Y%m%d_%H%M%S") +
            ".csv"
        )

        filepath = REPORT_DIR / filename

        try:
            with open(
                filepath,
                "w",
                newline="",
                encoding="utf-8-sig"
            ) as file:

                writer = csv.writer(file)

                writer.writerow([
                    "Timestamp",
                    "URL",
                    "Valid",
                    "Domain",
                    "Protocol",
                    "IP Based",
                    "Risk Score",
                    "Risk Level",
                    "Findings"
                ])

                for item in self.history:
                    findings = "; ".join(
                        finding["issue"]
                        for finding in item["findings"]
                    )

                    writer.writerow([
                        item["timestamp"],
                        item["url"],
                        item["valid"],
                        item["domain"],
                        item["protocol"],
                        item["ip_address"],
                        item["risk_score"],
                        item["risk_level"],
                        findings
                    ])

            print(
                Colors.GREEN +
                f"\nReport exported: {filepath}" +
                Colors.RESET
            )

        except OSError as error:
            print(f"Export failed: {error}")

    # ======================================================
    #                     SCAN HISTORY
    # ======================================================

    def show_history(self):

        if not self.history:
            print("\nNo scans performed yet.")
            return

        print("\n" + "=" * 80)
        print("                       SCAN HISTORY")
        print("=" * 80)

        for index, item in enumerate(self.history, 1):
            print(
                f"{index:02d}. {item['url'][:45]:45} | "
                f"{item['risk_score']:3}/100 | "
                f"{item['risk_level']}"
            )

        print("=" * 80)


# ==========================================================
#                       MAIN APPLICATION
# ==========================================================

def show_banner():

    C = Colors

    print(C.CYAN + r"""
  ____  _     _     _     _   _ ___ _   _  ____
 |  _ \| |__ (_)___| |__ (_)_| | | | | | |  _ \
 | |_) | '_ \| / __| '_ \| | | |_| | | | | |_) |
 |  __/| | | | \__ \ | | | | |  _  | |_| |  __/
 |_|   |_| |_|_|___/_| |_|_| |_| |_|\___/|_|
""" + C.RESET)

    print(C.BOLD + f"       {APP_NAME} v{VERSION}" + C.RESET)
    print(C.BLUE + "=" * 65 + C.RESET)
    print("       Python-Based URL Security Analysis Tool")
    print(C.BLUE + "=" * 65 + C.RESET)


def show_menu():

    print("""
 [1] Analyze URL
 [2] View Scan History
 [3] Export CSV Report
 [4] Help
 [5] Exit
""")


def main():

    detector = PhishingURLDetector()

    show_banner()

    while True:

        show_menu()

        choice = input(" Select Option: ").strip()

        if choice == "1":

            url = input("\n Enter URL: ").strip()

            if not url:
                print("\nPlease enter a URL.")
                continue

            result = detector.analyze_url(url)
            detector.display_result(result)

        elif choice == "2":

            detector.show_history()

        elif choice == "3":

            detector.export_report()

        elif choice == "4":

            print("""
 HELP:
 - Enter a URL to analyze its structure.
 - Review suspicious indicators.
 - Check the calculated risk score.
 - Export scan history as CSV.
 - Type option 5 to exit.

 IMPORTANT:
 This is a heuristic analysis tool.
 It does not guarantee that a URL is safe.
 It does not visit or open submitted URLs.
            """)

        elif choice == "5":

            print(
                Colors.GREEN +
                "\nThank you for using Phishing URL Detector Pro." +
                Colors.RESET
            )
            break

        else:

            print(
                Colors.RED +
                "\nInvalid option. Please select 1-5." +
                Colors.RESET
            )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nApplication interrupted.")
