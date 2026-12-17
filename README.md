
# Phishing URL Detector PRO

A Python-based cybersecurity application designed to analyze URLs and identify potentially suspicious characteristics using heuristic analysis.

The project includes a command-line interface (CLI) and a professional desktop GUI built with PySide6.

## Features

### URL Analysis
- URL validation and parsing
- HTTP and HTTPS protocol detection
- IP-based URL detection
- Suspicious keyword identification
- URL length analysis
- Embedded credentials detection
- Excessive subdomain detection
- Punycode domain detection
- Suspicious file extension detection
- URL encoding analysis

### Security Assessment
- Risk scoring system (0-100)
- LOW RISK classification
- SUSPICIOUS classification
- HIGH RISK classification
- Detailed detection findings
- Severity indicators

### Desktop GUI
- Modern dark cybersecurity dashboard
- URL scanning interface
- Risk score visualization
- Detection findings table
- Scan statistics
- Session-based scan history
- CSV report export

### CLI
- Interactive URL analysis
- Terminal-based reports
- Scan history
- CSV export

## Technologies Used

- Python 3
- PySide6
- Regular Expressions
- urllib.parse
- ipaddress
- CSV
- datetime
- pathlib

## Project Structure

Phishing-URL-Detector/
│
├── phishing_detector.py
├── gui.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── tests/
│   └── test_detector.py
│
├── samples/
│
└── reports/

## Installation

### 1. Clone Repository

git clone https://github.com/YOUR-USERNAME/Phishing-URL-Detector.git

### 2. Open Project Directory

cd Phishing-URL-Detector

### 3. Install Dependencies

pip install -r requirements.txt

## Usage

### Run Command-Line Interface

python phishing_detector.py

### Run Desktop GUI

python gui.py

## Example Test URLs

Use these illustrative URLs for testing:

https://example.com

http://example.com

http://192.0.2.1/login

https://example.com/verify-account

## Risk Classification

| Risk Score | Classification |
|------------|----------------|
| 0-29 | LOW RISK |
| 30-59 | SUSPICIOUS |
| 60-100 | HIGH RISK |

## Reports

The application supports exporting scan history into CSV format.

Reports include:

- Timestamp
- URL
- Domain
- Protocol
- Risk Score
- Risk Level
- Detection Findings

## Important Security Notice

This project uses heuristic-based URL analysis.

It does not guarantee that a URL is safe or malicious.

A LOW RISK result does not mean that a website is verified safe.

The application does not visit or open submitted URLs.

Use this tool for educational purposes and authorized security analysis.

## Future Improvements

- Advanced domain analysis
- DNS intelligence
- Threat intelligence API integration
- Improved URL reputation checking
- Persistent scan history
- Advanced GUI visualizations
- Automated unit testing

## Author

Haider Ali

Python Developer | Ethical Cybersecurity Learner

## License

MIT License
