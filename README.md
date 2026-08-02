# Simple Port Scanner

A multi-threaded TCP/UDP port scanner written in Python. Supports banner grabbing, saving results to a file (txt/json), and colored terminal output via `rich`.

![CI](https://github.com/emircanbastopcu/port-scanner/actions/workflows/ci.yml/badge.svg)

## Features

- TCP and/or UDP port scanning (`--protocol tcp|udp|both`)
- Fast scanning with multi-threading
- Banner grabbing on open ports (`--banner`)
- Save results to `.txt` or `.json` (`--output`)
- Service name lookup for common ports (HTTP, SSH, FTP, MySQL, etc.)
- Colored table output when `rich` is installed, falls back to plain text otherwise
- Configurable timeout and thread count
- Works with hostnames or IP addresses
- Includes unit tests and GitHub Actions CI

## Installation

```bash
git clone https://github.com/emircanbastopcu/port-scanner.git
cd port-scanner
pip install -r requirements.txt
```

> Note: `rich` is optional. If it's not installed, the script automatically falls back to plain text output without errors.

## Usage

```bash
python port_scanner.py <target> [options]
```

### Options

| Option              | Description                                     | Default |
|---------------------|--------------------------------------------------|---------|
| `--start-port`      | Starting port                                     | 1       |
| `--end-port`         | Ending port                                       | 1024    |
| `--threads`          | Number of concurrent threads                      | 100     |
| `--timeout`          | Connection timeout (seconds)                      | 0.5     |
| `--protocol`         | `tcp`, `udp`, or `both`                           | tcp     |
| `--banner`           | Attempt banner grabbing on open TCP ports          | off     |
| `--output`           | Output file path                                   | none    |
| `--output-format`    | `txt` or `json`                                    | txt     |

### Examples

```bash
# Scan the first 1024 ports on localhost
python port_scanner.py 127.0.0.1

# Scan a specific range
python port_scanner.py 192.168.1.1 --start-port 20 --end-port 100

# TCP + UDP together, with banner grabbing
python port_scanner.py example.com --protocol both --banner

# Save results as JSON
python port_scanner.py 192.168.1.1 --output result.json --output-format json

# Faster scan with more threads
python port_scanner.py example.com --threads 200 --timeout 0.3
```

### Example output

```
==================================================
Target      : 127.0.0.1 (127.0.0.1)
Port range  : 1-1024
Protocol    : TCP
Started at  : 2026-08-02 14:30:00
==================================================
[+] TCP    22 OPEN  (SSH)
[+] TCP    80 OPEN  (HTTP)  -> HTTP/1.1 200 OK
==================================================
[i] Ports scanned : 1024
[i] Results found : 2
--------------------------------------------------
TCP     22 open           SSH
TCP     80 open           HTTP  -> HTTP/1.1 200 OK
[i] Scan duration : 1.84 seconds
==================================================
```

## Running tests

```bash
python -m unittest discover -s tests -v
```

or, if `pytest` is installed:

```bash
pytest tests/
```

## Project structure

```
port-scanner/
├── port_scanner.py          # Main script
├── requirements.txt          # Dependencies
├── README.md
├── LICENSE
├── .gitignore
├── tests/
│   └── test_port_scanner.py  # Unit tests
└── .github/
    └── workflows/
        └── ci.yml             # GitHub Actions CI (tests + lint)
```

## ⚠️ Warning

This tool should only be used against systems you **own** or have **explicit permission** to scan. Scanning systems without authorization is illegal in many jurisdictions. UDP scan results are inherently less reliable due to the stateless nature of the protocol. This project is for educational purposes only.

## License

MIT License - see the [LICENSE](LICENSE) file for details.
