# Development Notes - XSSPop BBOT Module

This document records the development process, key decisions, and architecture of the xsspop BBOT module, developed with assistance from Claude (Anthropic).

## Project Overview

**Goal:** Create a custom BBOT module that validates reflected parameter findings by executing XSS payloads via Nuclei's headless browser detection, converting unconfirmed FINDING events into confirmed FINDING events (severity HIGH, confidence CONFIRMED).

**Development Date:** 2025-12-18
**Author:** @k11h
**AI Assistant:** Claude (Anthropic)

## Architecture Decisions

### Core Design

1. **Event Flow:**
   - Consumes: `FINDING` events from `reflected_parameters` module
   - Produces: confirmed `FINDING` events (severity HIGH, confidence CONFIRMED) for XSS
   - Processing: Executes Nuclei with headless Chrome to validate XSS
   - Note: BBOT 3.0 removed the `VULNERABILITY` event type entirely

2. **Module Type:** Active scanning module with flags: `active`, `loud`, `invasive`, `web-heavy` (BBOT 3.0 removed `aggressive` and renamed `web-thorough` → `web-heavy`; every module must declare `safe`/`loud`/`invasive`)

3. **Dependencies:**
   - BBOT 3.0+
   - Nuclei 3.6+ (installed by BBOT)
   - Chromium (auto-installed via `deps_apt`)

### Key Technical Decisions

#### 1. Parameter Extraction Strategy

**Challenge:** Extract parameter names from FINDING events to reconstruct URLs for testing.

**Solution:** Two-tier approach:
- **Primary:** Access parent `WEB_PARAMETER` event via `event.parent` (robust, direct access to parameter data)
- **Fallback:** Regex parsing of FINDING description (handles edge cases if parent chain unavailable)

**Rationale:** Parent access is cleaner and won't break if description format changes, but fallback ensures resilience.

```python
# Primary method
if hasattr(event, 'parent') and event.parent:
    if parent.type == "WEB_PARAMETER":
        param_name = parent.data.get("name")

# Fallback method
if not param_name:
    match = re.search(r'Name:\s*\[([^\]]+)\]', description)
```

#### 2. URL Reconstruction

Reconstruct full URLs with parameters for Nuclei fuzzing:
```python
separator = "&" if "?" in url else "?"
full_url = f"{url}{separator}{param_name}=FUZZ"
# Example: https://example.com/catalog?searchTerm=FUZZ
```

Nuclei's DAST mode replaces `FUZZ` with actual XSS payloads during testing.

#### 3. Headless-Specific Rate Limiting

**Challenge:** BBOT's nuclei module doesn't expose headless-specific configuration options.

**Discovery:** Nuclei headless mode uses **different flags** than standard nuclei:
- Standard: `-rl` (ratelimit), `-c` (concurrency), `-bs` (batch_size)
- Headless: `-hbs` (headless-bulk-size), `-headc` (headless-concurrency), `-page-timeout` (page load timeout)

**Solution:** Define headless-specific options directly in xsspop module:
```python
options = {
    "headless_bulk_size": 10,
    "headless_concurrency": 10,
    "page_timeout": 20,
    ...
}
```

**Rationale:** BBOT's nuclei module doesn't support these headless-only flags, so they must be xsspop-specific options.

#### 4. Timeout Handling

**Evolution:**
1. Initially tried custom timeout with `asyncio.wait_for()`
2. Discovered BBOT's universal `module_timeout` option
3. Switched to native BBOT timeout (cleaner, more consistent)

**Current approach:**
```yaml
modules:
  xsspop:
    module_timeout: 30  # Handles all event processing timeouts
```

**Calculation:** `(num_payloads × xss_dialog_timeout) + buffer`
- 10 payloads × 2s + 10s = 30s default

#### 5. Chrome Launcher Issues

**Challenge:** Intermittent "Failed to get the debug url" errors when running multiple Chrome instances.

**Solution:** Chrome headless options support:
```yaml
headless_options:
  - --ignore-certificate-errors  # Accept self-signed certs
  - --remote-debugging-port=0    # Random port (prevents conflicts)
```

**Rationale:** Allows users to tune Chrome behavior for their environment without code changes.

#### 6. Template Variables

**Challenge:** Nuclei template variable passing had issues with boolean/complex types.

**Solution:** Simplified to only pass `xss_dialog_timeout` as string:
```bash
nuclei -V xss_dialog_timeout=2s
```

Removed `fuzzing_mode` and `stop_at_first_match` as template variables - set directly in template YAML instead.

#### 7. Vulnerability URL Preservation

**Challenge:** BBOT normalizes URL fields, stripping query parameters from FINDING events.

**Solution:** Include full payload URL in description field:
```python
# Extract actual vulnerable URL from nuclei's extracted-results
vuln_url = extracted[0] if extracted else matched_at

# Include in description
description += f"Successful payload: {', '.join(extracted)}."
```

**Result:**
- `url` field: Normalized base URL (BBOT standard)
- `description`: Contains full URL with working payload

## Configuration Philosophy

### Module-Specific Options

BBOT 3.0 replaced the legacy `options`/`options_desc` dicts with a pydantic schema:

```python
from bbot.core.config.models import BaseModuleConfig, Field

class Config(BaseModuleConfig):
    headless_bulk_size: int = Field(10, description="...")
    ...
```

The universal options `module_threads`, `module_timeout`, and `batch_size` are declared on `BaseModuleConfig` and remain valid in presets without redeclaration. Config values are still read via `self.config.get("option_name")`.

- `headless_bulk_size`: Hosts analyzed in parallel per template (default: 10)
- `headless_concurrency`: Templates executed in parallel (default: 10)
- `page_timeout`: Seconds to wait for each page to load (default: 20)
- `xss_dialog_timeout`: Template-specific timing (default: 2s)
- `headless_options`: Chrome configuration (default: [])
- `template_path`: Template location (default: xss-headless.yaml)

### Universal BBOT Options
- `module_threads`: Parallel processing (default: 3)
- `module_timeout`: Per-URL timeout (default: 30s)

## Nuclei Template Details

**File:** `xss-headless.yaml`

**Key Features:**
- 10 XSS payload variations (attribute breakout, script context, polyglots, etc.)
- Headless browser `waitdialog` action with configurable timeout
- Query parameter fuzzing with `mode: multiple`
- `stop-at-first-match: true` for efficiency
- Extracts successful payload URL via `extracted-results`

**Variable:** `xss_dialog_timeout` (default: 2s)

## Performance Optimization

### Parallel Processing
- `module_threads: 3` - Run 3 nuclei instances simultaneously
- Speeds up testing when multiple reflected parameters found
- Chrome `--remote-debugging-port=0` prevents port conflicts

### Timeout Prevention
- `module_timeout: 30` - Kill hung processes automatically
- Prevents Chrome zombie processes from scan interruptions

## Testing & Validation

**Test Target:** ginandjuice.shop (intentionally vulnerable test site)

**Successful Detection:**
```
[FINDING] Parameter [searchTerm] reflected in response body
[FINDING] Severity: [HIGH] Confidence: [CONFIRMED] Confirmed XSS vulnerability detected via headless browser alert dialog
```

**Validation:** Module successfully converts reflected parameter findings into confirmed XSS findings via headless browser alert detection.

## Known Issues & Limitations

1. **Chrome Launcher Warnings:**
   - Occasional "Failed to get the debug url" stderr warnings
   - Non-blocking, doesn't prevent XSS detection
   - Likely race conditions with parallel Chrome instances

2. **Scan Interruption Cleanup:**
   - Ctrl+C may leave orphaned Chrome processes
   - Manual cleanup: `pkill -9 chromium`
   - Acceptable trade-off vs. complex process management

3. **GET Parameters Only:**
   - Current implementation focuses on GET-based XSS
   - POST parameter support could be added in future

## Development Iterations

### Major Milestones

1. **Initial Implementation:** Basic module structure, nuclei execution
2. **Parameter Extraction:** Added parent event access with fallback
3. **URL Reconstruction:** Build full URLs with parameters
4. **Template Integration:** Nuclei headless template with multiple payloads
5. **Rate Limit Inheritance:** Removed duplication, inherit from nuclei config
6. **Chrome Options:** Added `headless_options` for launcher tuning
7. **Timeout Optimization:** Switched to BBOT native `module_timeout`
8. **Documentation:** Comprehensive README with examples and troubleshooting
9. **BBOT 3.0 Migration (2026-07-30):** Migrated to BBOT 3.0 module API
   - `options`/`options_desc` dicts → `class Config(BaseModuleConfig)` pydantic schema
   - Flags: `aggressive` removed → `loud` + `invasive`; `web-thorough` → `web-heavy`
   - `VULNERABILITY` event type removed → `FINDING` with required `name` + `confidence` fields (FINDING data validated against fixed allowlist)
   - Preset: `httpx` module → `http`; `spider-intense` → `spider-heavy` in condition warning

### Refinements

- Removed duplicate SUCC/INFO log messages (cleaner output)
- Simplified template variables (only xss_dialog_timeout)
- Added verification step to installation docs
- Clarified nuclei headless browser initialization process

## Code Quality

### Design Patterns

1. **Separation of Concerns:**
   - `setup()`: Initialization and validation
   - `filter_event()`: Event filtering logic
   - `handle_event()`: Main orchestration
   - `execute_nuclei()`: External command execution
   - `parse_nuclei_output()`: Result parsing
   - `emit_vulnerability()`: Event emission

2. **Error Handling:**
   - Graceful fallbacks (parent event → description parsing)
   - Non-blocking warnings (nuclei stderr logged, doesn't fail)
   - Explicit validation (template existence, nuclei installation)

3. **Configuration:**
   - Sensible defaults (150 rps, 25 concurrency, 2s timeout)
   - Inheritance from nuclei (DRY principle)
   - User overrides via preset or CLI

## Future Enhancements

Potential improvements for consideration:

1. **POST Parameter Support:** Extend to test POST-based reflected parameters
2. **Custom Payload Sets:** Allow users to specify custom XSS payload files
3. **Severity Mapping:** Different severities based on context (stored vs reflected)
4. **Deduplication:** Prevent testing same URL+parameter multiple times
5. **Rate Limit Awareness:** Throttle based on target response times
6. **Report Generation:** Structured output with POC details

## Resources

- **BBOT Documentation:** https://www.blacklanternsecurity.com/bbot/
- **Module Development Guide:** https://www.blacklanternsecurity.com/bbot/Stable/dev/module_howto/
- **Nuclei Documentation:** https://docs.projectdiscovery.io/nuclei/
- **BBOT GitHub:** https://github.com/blacklanternsecurity/bbot
- **Nuclei GitHub:** https://github.com/projectdiscovery/nuclei

## Credits

- **BBOT:** Black Lantern Security
- **Nuclei:** ProjectDiscovery
- **Development Assistance:** Claude (Anthropic)
- **Author:** @k11h

## License

This module follows the same license as BBOT.

---

**Last Updated:** 2025-12-18
**Status:** Production Ready
