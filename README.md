
OWASP ZAP Automated Scanner

A Python-based automated web vulnerability scanner using **OWASP ZAP API**.
This tool performs **Spider Scanning**, **Active Scanning**, and **HTML Report Generation** with one command.

 Features

 Feature                 Description
Spider Scan             Crawls the target website to discover URLs
Active Scan             Performs security testing on discovered pages
HTML Report             Automatically generates and saves scan results
Supports HTTP & HTTPS   Works with most websites

 Project Structure

OWASP-ZAP-PROJECT/
 ├── docs/            # Documentation files (notes, diagrams, etc.)
 ├── reports/         # Generated HTML scan reports
 ├── scripts/         # Main Python scripts (e.g., zap_script.py)
 ├── venv/            # Virtual environment (should be ignored in GitHub)
 └── website/         # Optional test website or static assetsYou can ignore the `venv/` folder when uploading to GitHub by using `.gitignore`.

        Installation
Make sure OWASP ZAP is installed on your system.
Then install Python dependencies:
pip install -r requirements.txt

        Usage
Start OWASP ZAP in daemon mode
/usr/share/zaproxy/zap.sh -daemon -port 8090 -host 127.0.0.1 -config api.disablekey=true
       Run the scanner
python scripts/zap_script.py
Enter the target URL when prompted:
Enter URL to scan: http://example.com
      View the generated report
Your scan report will be saved in the `reports/` folder as `.html`.

Future Work / Improvements

Add multi-threaded scanning support
Support for API scanning (OpenAPI / Swagger)Add PDF report export
Create web-based frontend

 Contributors

Name        GitHub
Kidest      https://github.com/kidest-08

Want to contribute? Feel free to submit a pull request!
           Author
GitHub: https://github.com/kidest-08
If you like this project, don’t forget to star the repository!
  my readme.md fill is shows like this
=======
# security-lab
Local web security lab + OWASP ZAP scans (XSS, SQLi, CSRF, clickjacking) — educational/demo
>>>>>>> origin/main
