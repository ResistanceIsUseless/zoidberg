# Testing Zoidberg

## Prerequisites
```bash
source .envrc
```

## Build
```bash
go build -o zoidberg ./cmd/zoidberg
```

## Test Targets

### Pentest (192.168.0.0/24)
```bash
./zoidberg --target 192.168.0.0/24 --mode pentest
# or
./zoidberg "do a network penetration test of 192.168.0.0/24"
```

### Recon / Bug Bounty
```bash
./zoidberg --target example.com --mode recon
./zoidberg --target example.com --mode bounty
# or
./zoidberg "do recon on example.com and find vulnerabilities"
```

### Resume Previous Session
```bash
./zoidberg --resume latest
```

### With WebUI
```bash
./zoidberg --target <target> --mode <mode> --webui :8080
```

### Dry Run (verify config only)
```bash
./zoidberg --target example.com --mode recon --dry-run
```

## Generate Report
```bash
./zoidberg report latest ./reports
```
