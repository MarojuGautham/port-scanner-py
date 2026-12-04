# Port Scanner


## Features
- Multithreaded TCP connect scanning
- Banner grabbing
- JSON/CSV export

## Installation
```bash
git clone https://github.com/YOUR-USERNAME/port-scanner-py.git
cd port-scanner-py
pip install -r requirements.txt
```

## Usage
```bash
python src/scanner.py scanme.nmap.org -p 1-1024 -t 100
```

## Sample Output
![demo](docs/screenshots/demo.png)

## How It Works
Short explanation of your approach.

## Limitations & Roadmap
- [x] TCP connect scan
- [ ] UDP scan
- [ ] Service fingerprinting

## Disclaimer
For authorized security testing and education only. Only scan systems you own or have written permission to test.

## License
MIT