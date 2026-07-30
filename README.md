# XSSPop - BBOT Module for XSS Validation

[![Python Version](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![BBOT](https://img.shields.io/badge/BBOT-3.0+-green.svg)](https://github.com/blacklanternsecurity/bbot)
[![Nuclei](https://img.shields.io/badge/Nuclei-3.6+-orange.svg)](https://github.com/projectdiscovery/nuclei)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Maintained](https://img.shields.io/badge/maintained-yes-brightgreen.svg)](https://github.com/yourusername/bbot-module-xsspop)

A BBOT module that validates findings from the reflected_parameter module by testing XSS payloads using Nuclei's headless browser detection. Checks unconfirmed FINDING events and turns them into confirmed FINDING events (HIGH severity, CONFIRMED confidence) when XSS alert pops.

![screenshot](screen.png)

## Overview

**xsspop** consumes FINDING events from the `reflected_parameters` module and uses Nuclei with headless browser testing to confirm whether reflected parameters are actually exploitable for XSS attacks. It tests multiple XSS payloads and only emits a confirmed FINDING when an alert dialog is successfully triggered in a headless browser. (BBOT 3.0 removed the VULNERABILITY event type; confirmed findings are emitted as FINDING events with `severity: HIGH` and `confidence: CONFIRMED`.)

## Features

- ✓ Validates reflected parameters for confirmed XSS vulnerabilities
- ✓ Uses headless Chrome browser for real-world XSS detection
- ✓ Tests 10 different XSS payloads (polyglots, context escapes, etc.)
- ✓ Parallel processing of multiple findings (3 concurrent threads)
- ✓ Automatic timeout handling (30s per URL)
- ✓ Emits confirmed FINDING events (HIGH severity / CONFIRMED confidence) for XSS
- ✓ Full payload information in vulnerability description

## Installation

### Prerequisites

```bash
# Install BBOT (includes nuclei as dependency)
pipx install bbot
```

### Setup

1. Clone the repository:
```bash
cd ~/tools
git clone https://github.com/yourusername/bbot-module-xsspop.git xsspop
cd xsspop
```

2. Update the module path in `preset.yaml`:
```yaml
module_dirs:
  - /home/youruser/tools/xsspop  # Update this to your actual path
```

3. Initialize nuclei and download headless browser (first run only):
```bash
# Ensure nuclei is installed by BBOT
bbot -m nuclei --dry-run

# Download headless browser components
~/.bbot/tools/nuclei -headless
```

### Verify Installation

```bash
# Check module is recognized by BBOT
bbot -p ./preset.yaml -l | grep xsspop
```

## Usage

### Basic Scan

```bash
cd ~/tools/xsspop
bbot -p ./preset.yaml -t example.com
```

### With Spider Enabled (Recommended)

```bash
bbot -p ./preset.yaml -p spider -t example.com
```

### Verbose Output

```bash
bbot -p ./preset.yaml -t example.com -v
```

### Custom Configuration

```bash
# Adjust timeout for slower targets
bbot -p ./preset.yaml -t example.com -c modules.xsspop.module_timeout=60

# Increase parallel threads
bbot -p ./preset.yaml -t example.com -c modules.xsspop.module_threads=5

# Adjust headless rate limiting
bbot -p ./preset.yaml -t example.com -c modules.xsspop.headless_bulk_size=5
```

## Configuration Options

### Module-Specific Options

| Option | Default | Description |
|--------|---------|-------------|
| `module_threads` | 3 | Number of parallel nuclei instances (BBOT universal option) |
| `module_timeout` | 30 | Timeout in seconds per URL (BBOT universal option) |
| `headless_bulk_size` | 10 | Maximum number of hosts analyzed in parallel per template |
| `headless_concurrency` | 10 | Maximum number of headless templates executed in parallel |
| `page_timeout` | 20 | Seconds to wait for each page to load in headless mode |
| `xss_dialog_timeout` | 2s | Max time to wait for alert dialog in nuclei template |
| `headless_options` | [] | Additional Chrome options for headless mode (see Chrome Options below) |
| `template_path` | xss-headless.yaml | Path to Nuclei template (relative or absolute) |

**Example configuration:**
```yaml
modules:
  xsspop:
    module_threads: 3
    module_timeout: 30
    headless_bulk_size: 10
    headless_concurrency: 10
    page_timeout: 20
    xss_dialog_timeout: 2s
```

### Chrome Options

The `headless_options` parameter allows you to pass additional flags to Chrome:

**Common options:**
- `--ignore-certificate-errors` - Accept invalid/self-signed SSL certificates
- `--remote-debugging-port=0` - Use random port (prevents conflicts with parallel instances)
- `--disable-gpu` - Reduce resource usage
- `--disable-dev-shm-usage` - Use /tmp instead of /dev/shm
- `--no-sandbox` - Disable sandbox (use with caution)

**Example:**
```yaml
modules:
  xsspop:
    headless_options:
      - --ignore-certificate-errors
      - --remote-debugging-port=0
```

### Timeout Calculation

When adding more payloads to the Nuclei template, adjust `module_timeout`:

```
module_timeout = (num_payloads × xss_dialog_timeout) + 10s buffer
```

**Examples:**
- 10 payloads × 2s + 10s = 30s (current default)
- 20 payloads × 2s + 10s = 50s
- 50 payloads × 2s + 10s = 110s

## How It Works

### Event Flow

```
1. reflected_parameters module
   ↓ (emits FINDING event)
2. xsspop module
   ↓ (extracts parameter name)
   ↓ (reconstructs URL with parameter)
   ↓ (executes nuclei headless test)
   ↓ (confirms XSS via browser alert)
3. FINDING event (HIGH severity, CONFIRMED confidence)
```

### Detection Process

1. **Consumes FINDING events** from `reflected_parameters` module
2. **Extracts parameter name** from parent WEB_PARAMETER event (with fallback to description parsing)
3. **Reconstructs URL** with parameter (e.g., `?searchTerm=FUZZ`)
4. **Executes Nuclei** with headless browser testing and DAST mode
5. **Tests XSS payloads** - attempts to trigger JavaScript alert dialogs
6. **Confirms vulnerability** - only emits a confirmed FINDING if alert successfully fires
7. **Includes proof** - full URL with successful payload in description

### XSS Payloads Tested

The `xss-headless.yaml` template tests 10 different XSS vectors:

1. `"><img src onerror=alert(1)>` - Attribute breakout + event handler
2. `"autofocus onfocus=alert(2)//` - Attribute injection + comment bypass
3. `</script><script>alert(3)</script>` - Script context breakout
4. `'-alert(4)-'` - Expression context (template literals)
5. `\'-alert(5)//` - Escaped quote bypass
6. `javascript:alert(6)` - Protocol handler
7. `"'--!><svg onload=alert(7)>` - Polyglot
8. `'><img src=x onerror=alert(8)>` - Single quote breakout
9. `<svg/onload=alert(9)>` - Compact SVG
10. `<img src=x onerror=alert(10)>` - Simple img tag

## Output

### FINDING Event Structure

```json
{
  "name": "Reflected XSS",
  "severity": "HIGH",
  "confidence": "CONFIRMED",
  "host": "example.com",
  "url": "https://example.com/search",
  "description": "Confirmed XSS vulnerability detected via headless browser alert dialog. Template: k11h-xss-headless. Successful payload: https://example.com/search?q=\\'-alert(5)//. Original finding from reflected_parameters: [GETPARAM] Parameter value reflected in response body. Name: [q] Source Module: [excavate]"
}
```

## Preset Configuration

The included `preset.yaml` configures a complete XSS testing workflow:

- **http** - Visits web pages
- **paramminer_getparams** - Discovers GET parameters
- **reflected_parameters** - Identifies reflected parameters
- **xsspop** - Validates XSS vulnerabilities (this module)
- **spider** - Crawls for more URLs and parameters

## Troubleshooting

### No Vulnerabilities Found

1. Ensure `reflected_parameters` is finding reflected parameters first
2. Check if target has WAF/XSS protections
3. Try increasing `xss_dialog_timeout` for slower targets
4. Run with `-v` flag to see detailed execution logs

## Development

### File Structure

```
xsspop/
├── xsspop.py              # BBOT module
├── xss-headless.yaml      # Nuclei template
├── preset.yaml            # BBOT preset
└── README.md              # Documentation
```

## Example

```bash
bbot -p ./preset.yaml -t ginandjuice.shop
```

**Output:**
```
[FINDING] Parameter [searchTerm] reflected in response body
[FINDING] Severity: [HIGH] Confidence: [CONFIRMED] Confirmed XSS vulnerability detected via headless browser alert dialog
```

## License

This module follows the same license as BBOT.

## Contributing

Issues and improvements welcome! This module is designed to work with BBOT's architecture and follows its development patterns.
