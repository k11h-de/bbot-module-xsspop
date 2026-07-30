"""
XSSPop Module for BBOT
Validates reflected parameter findings by testing XSS payloads using headless browser detection.
Consumes FINDING events from reflected_parameters and emits confirmed FINDING events (severity HIGH, confidence CONFIRMED) for XSS.
"""

import json
from pathlib import Path
from bbot.modules.base import BaseModule
from bbot.core.config.models import BaseModuleConfig, Field


class xsspop(BaseModule):
    watched_events = ["FINDING"]
    produced_events = ["FINDING"]
    flags = ["active", "loud", "invasive", "web-heavy"]
    meta = {
        "description": "Validates reflected parameters for XSS vulnerabilities using Nuclei headless browser detection",
        "created_date": "2025-12-18",
        "author": "@k11h",
    }

    class Config(BaseModuleConfig):
        headless_bulk_size: int = Field(
            10, description="Maximum number of hosts analyzed in parallel per template"
        )
        headless_concurrency: int = Field(
            10, description="Maximum number of headless templates executed in parallel"
        )
        page_timeout: int = Field(20, description="Seconds to wait for each page to load in headless mode")
        xss_dialog_timeout: str = Field(
            "2s", description="Maximum time to wait for alert dialog (e.g., '2s', '5s')"
        )
        headless_options: list[str] = Field(
            default_factory=list,
            description="Additional Chrome options for headless mode (e.g., ['--disable-gpu', '--no-sandbox'])",
        )
        template_path: str = Field(
            "xss-headless.yaml", description="Path to the xss-headless.yaml Nuclei template (relative or absolute)"
        )

    deps_apt = ["chromium"]  # Required for headless browser testing

    async def setup(self):
        """
        Verify nuclei is installed and the XSS template exists
        """
        # Check if nuclei is installed
        nuclei_path = self.helpers.which("nuclei")
        if not nuclei_path:
            return None, "nuclei is not installed. Please install nuclei first."

        self.nuclei_path = nuclei_path
        self.verbose(f"Found nuclei at: {nuclei_path}")

        # Resolve template path
        template_path = self.config.get("template_path")
        template_file = Path(template_path)

        # Check if path is relative, make it absolute from module directory
        if not template_file.is_absolute():
            # Try current working directory first
            if not template_file.exists():
                # Try relative to the tools/xsspop directory
                module_dir = Path(__file__).parent
                template_file = module_dir / template_path

        if not template_file.exists():
            return None, f"Nuclei template not found at: {template_file}"

        self.template_path = str(template_file.resolve())
        self.info(f"Using Nuclei template: {self.template_path}")

        # Get xsspop-specific configuration
        self.headless_bulk_size = self.config.get("headless_bulk_size")
        self.headless_concurrency = self.config.get("headless_concurrency")
        self.page_timeout = self.config.get("page_timeout")
        self.dialog_timeout = self.config.get("xss_dialog_timeout")
        self.headless_options = self.config.get("headless_options")

        self.verbose(
            f"Configuration: headless_bulk_size={self.headless_bulk_size}, "
            f"headless_concurrency={self.headless_concurrency}, page_timeout={self.page_timeout}s, "
            f"dialog_timeout={self.dialog_timeout}"
        )

        return True

    async def filter_event(self, event):
        """
        Filter events to only process FINDING events from reflected_parameters module
        """
        if event.type == "FINDING":
            # Check if this is from reflected_parameters
            if "reflected" in event.data.get("description", "").lower():
                return True, "FINDING event from reflected_parameters"
            else:
                return False, "FINDING event not from reflected_parameters"
        return False, "Not a FINDING event"

    async def handle_event(self, event):
        """
        Process FINDING events and test for XSS vulnerabilities
        """
        # Extract URL from the FINDING event
        url = event.data.get("url")
        if not url:
            self.warning(f"No URL found in FINDING event: {event}")
            return

        # Try to get parameter name from parent WEB_PARAMETER event
        param_name = None
        param_value = None

        # Check if event has parent chain and look for WEB_PARAMETER
        if hasattr(event, 'parent') and event.parent:
            parent = event.parent
            if parent.type == "WEB_PARAMETER":
                param_name = parent.data.get("name")
                param_value = parent.data.get("value")
                self.verbose(f"Found parameter from parent WEB_PARAMETER event: {param_name}={param_value}")

        # Fallback: extract parameter name from description
        if not param_name:
            description = event.data.get("description", "")
            param_name = self.extract_parameter_name(description)
            self.verbose(f"Extracted parameter name from description: {param_name}")

        if not param_name:
            self.warning(f"Could not extract parameter name from FINDING: {event}")
            return

        # Reconstruct URL with parameter
        separator = "&" if "?" in url else "?"
        full_url = f"{url}{separator}{param_name}=FUZZ"

        self.verbose(f"Testing URL for XSS: {full_url}")

        # Build and execute nuclei command
        vulnerabilities = await self.execute_nuclei(full_url, event)

        # Emit confirmed FINDING events for confirmed XSS
        for vuln in vulnerabilities:
            await self.emit_finding(vuln, event)

    def extract_parameter_name(self, description):
        """
        Extract parameter name from reflected_parameters FINDING description
        Format: "[GETPARAM] Parameter value reflected in response body. Name: [paramname]"
        """
        import re
        match = re.search(r'Name:\s*\[([^\]]+)\]', description)
        if match:
            return match.group(1)
        return None

    async def execute_nuclei(self, url, parent_event):
        """
        Execute nuclei with the XSS template and return list of confirmed vulnerabilities
        """
        vulnerabilities = []

        # Build nuclei command
        command = [
            self.nuclei_path,
            "-u", url,
            "-t", self.template_path,
            "-hbs", str(self.headless_bulk_size),
            "-headc", str(self.headless_concurrency),
            "-page-timeout", str(self.page_timeout),
            "-V", f"xss_dialog_timeout={self.dialog_timeout}",
            "-silent",
            "-headless",
            "-dast",
            "-jsonl",  # Output in JSON lines format
        ]

        # Add headless Chrome options if configured
        if self.headless_options:
            for option in self.headless_options:
                command.extend(["-ho", option])

        self.verbose(f"Executing: {' '.join(command)}")

        try:
            # Execute nuclei command
            # Timeout is handled by BBOT's universal module_timeout option
            result = await self.run_process(command)

            if result.returncode != 0:
                self.warning(f"Nuclei returned non-zero exit code: {result.returncode}")
                if result.stderr:
                    self.debug(f"Nuclei stderr: {result.stderr}")

            # Parse JSON output
            if result.stdout:
                vulnerabilities = self.parse_nuclei_output(result.stdout, url, parent_event)

        except Exception as e:
            self.error(f"Error executing nuclei: {e}")

        return vulnerabilities

    def parse_nuclei_output(self, output, url, parent_event):
        """
        Parse nuclei JSONL output and extract vulnerability details
        """
        vulnerabilities = []

        for line in output.strip().split("\n"):
            if not line.strip():
                continue

            try:
                result = json.loads(line)

                # Extract vulnerability details
                template_id = result.get("template-id", "unknown")
                matcher_name = result.get("matcher-name", "")
                severity = result.get("info", {}).get("severity", "high").upper()
                # BBOT 3.0 FINDING severities: INFO, LOW, MEDIUM, HIGH, CRITICAL
                if severity not in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
                    severity = "HIGH"
                matched_at = result.get("matched-at", url)
                host = result.get("host", parent_event.data.get("host", ""))
                extracted = result.get("extracted-results", [])

                # Use the extracted URL (which contains the successful payload) as the vulnerability URL
                # If extracted results exist, use the first one, otherwise fall back to matched-at
                vuln_url = extracted[0] if extracted else matched_at

                # Build description
                description = f"Confirmed XSS vulnerability detected via headless browser alert dialog. "
                if matcher_name:
                    description += f"Matcher: {matcher_name}. "
                if extracted:
                    description += f"Successful payload: {', '.join(extracted)}. "

                vuln_data = {
                    "severity": severity,
                    "host": host,
                    "url": vuln_url,
                    "description": description,
                    "template_id": template_id,
                }

                vulnerabilities.append(vuln_data)

            except json.JSONDecodeError as e:
                self.debug(f"Failed to parse nuclei output line: {line[:100]}... Error: {e}")
            except Exception as e:
                self.error(f"Error processing nuclei result: {e}")

        return vulnerabilities

    async def emit_finding(self, vuln_data, parent_event):
        """
        Emit a confirmed FINDING event for XSS (BBOT 3.0 removed the VULNERABILITY event type)
        """
        # Create finding data structure
        # Note: Include the full URL with payload in the description since bbot may normalize the URL field
        # FINDING data is validated against a fixed allowlist:
        # name, severity, confidence, description are required; host, url are optional
        data = {
            "name": "Reflected XSS",
            "severity": vuln_data["severity"],
            "confidence": "CONFIRMED",
            "host": vuln_data["host"],
            "url": vuln_data["url"],
            "description": vuln_data["description"],
        }

        # Emit FINDING event with parent relationship
        await self.emit_event(
            data,
            "FINDING",
            parent=parent_event,
            context=f"XSS confirmed via headless browser testing (Template: {vuln_data['template_id']})",
        )
