# Web Scanner

A simple Python port scanner with basic banner analysis and outdated software warnings.

## Features

- Scans a default list of common ports for open services
- Supports custom port lists and port ranges
- Performs simple banner grabs for HTTP services
- Detects example outdated software signatures in service banners
- Writes a text report to a file

## Requirements

- Python 3.7+ installed

## Usage

Run the scanner from the workspace directory:

```bash
python web-scanner
```

The script will prompt for a target hostname or IP address if one is not provided on the command line.

### Scan a target directly

```bash
python web-scanner example.com
```

### Specify custom ports

```bash
python web-scanner example.com -p 22,80,443
```

### Specify a port range

```bash
python web-scanner example.com -p 20-25
```

### Save the report to a custom file

```bash
python web-scanner example.com -o custom_report.txt
```

### Set a custom socket timeout

```bash
python web-scanner example.com -t 5.0
```

## Output

The scanner writes the results to `vulnerability_report.txt` by default. The output file includes:

- target hostname/IP
- scan date and time
- open ports found
- captured banner text (when available)
- warning messages for matched outdated software signatures

## Notes and Limitations

- This scanner checks only the ports listed in `PORTS` by default.
- Banner analysis is simple and may not detect all software versions.
- Only HTTP ports use a `HEAD` request for banner capture.
- A lack of open ports in the scan list does not mean the target has no vulnerabilities.
- Use this tool only against systems you are authorized to test.

## Improvements made

- Added command-line argument support using `argparse`
- Added parsing for comma-separated ports and ranges
- Added socket context management and explicit timeouts
- Improved banner requests for HTTP ports
- Consolidated report generation and output handling
- Removed duplicate entrypoint code
