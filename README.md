# MCP-Based Cybersecurity Assessment Server

A Python-based cybersecurity assessment server built using the **Model Context Protocol (MCP)** and **FastMCP**. It exposes practical security assessment capabilities as tools that AI-compatible clients can discover and invoke.

The project demonstrates how AI assistants can interact with cybersecurity utilities through MCP, enabling structured security assessments without requiring the AI client to implement the underlying networking functions itself.

## Project Overview

Traditional cybersecurity utilities require users to execute individual commands and manually interpret their output. This project provides an MCP interface that allows compatible AI applications to invoke reusable Python-based security assessment tools.

The server currently provides three assessment capabilities:

1. HTTP Security Header Analysis
2. TLS Certificate Inspection
3. DNS Record Lookup

Each tool accepts structured inputs, performs its assessment, and returns structured results that can be interpreted by an MCP-compatible AI client.

## Key Features

### 1. HTTP Security Header Analysis

Examines HTTP response headers to identify the presence or absence of commonly recommended security headers.

Headers checked:

- Strict-Transport-Security
- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy

**Output:**
- HTTP response status
- Detected security headers
- Missing security headers
- Header values

### 2. TLS Certificate Inspection

Inspects the TLS certificate presented by a public HTTPS server.

Information collected:

- Certificate subject
- Certificate issuer
- TLS protocol version
- Negotiated cipher
- Certificate expiration date
- Remaining days until expiration
- Certificate expiration status

### 3. DNS Record Lookup

Performs hostname resolution and identifies available IP addresses.

Information collected:

- IPv4 addresses (A records)
- IPv6 addresses (AAAA records)
- Total resolved addresses

### 4. MCP Integration

The project uses FastMCP to expose Python functions as MCP tools.

AI-compatible MCP clients can:
- Discover available cybersecurity tools.
- Invoke assessment functions.
- Submit structured parameters.
- Receive structured assessment results.
- Use the returned information in AI-assisted security analysis.

## Architecture

```text
       MCP-Compatible AI Client
                  |
                  | MCP Protocol
                  |
          Cybersecurity MCP Server
                  |
             FastMCP
                  |
       +----------+----------+
       |          |          |
       v          v          v
     HTTP       TLS        DNS
   Header     Certificate  Record
  Analysis    Inspection   Lookup
       |          |          |
       +----------+----------+
                  |
          Python Libraries
                  |
       Structured Tool Results
                  |
          AI Client Response
```

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core development |
| Model Context Protocol | AI-tool communication |
| FastMCP | MCP server implementation |
| HTTPX | HTTP requests |
| SSL | TLS certificate inspection |
| Socket | Network and DNS resolution |
| IP Address | Public IP validation |

## Project Structure

```text
cyber-mcp-server/
│
├── server.py
│
├── requirements.txt
│
├── README.md
│
└── venv/
```

## Installation and Setup

### Prerequisites

- Kali Linux, Ubuntu, or another Linux distribution
- Python 3.10 or later
- pip
- Internet connectivity for public hostname assessments

### Step 1: Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/cyber-mcp-server.git

cd cyber-mcp-server
```

Replace `YOUR_USERNAME` with your GitHub username.

### Step 2: Create a Virtual Environment

```bash
python3 -m venv venv

source venv/bin/activate
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 4: Start the MCP Server

```bash
python server.py
```

The server starts using standard input/output (stdio) transport and waits for an MCP-compatible client to launch and communicate with it.

## Testing with MCP Inspector

MCP Inspector provides an interface for discovering and testing MCP server tools.

Run:

```bash
fastmcp dev server.py
```

Open the Inspector interface and connect to the local server.

Discover these tools:

```text
check_http_security_headers
inspect_tls_certificate
lookup_dns_records
```

### Example Tool Inputs

**HTTP Security Header Analysis**

```json
{
  "url": "https://example.com"
}
```

**TLS Certificate Inspection**

```json
{
  "hostname": "example.com",
  "port": 443
}
```

**DNS Record Lookup**

```json
{
  "hostname": "example.com"
}
```

Use the Inspector to execute the tools and examine their returned results.

## Example Assessment Workflow

1. Launch the MCP server.
2. Connect an MCP-compatible AI client.
3. Discover the available cybersecurity tools.
4. Select an assessment tool.
5. Submit an authorized public hostname or URL.
6. Execute the requested assessment.
7. Receive structured results.
8. Ask the AI client to explain the findings.

## Security Considerations

This project is intended for authorized security assessment and educational purposes.

- Test only systems you own or have explicit permission to assess.
- The HTTP analysis does not crawl websites or submit forms.
- HTTP redirects are not automatically followed.
- TLS verification is enabled for certificate inspection.
- Private, local, and reserved IP addresses are rejected by the basic hostname validation.
- The current DNS implementation uses system hostname resolution rather than performing a complete DNS record enumeration.
- The implementation is a learning prototype, not a production-grade vulnerability scanner.

**Important:** Missing security headers are configuration observations, not automatically exploitable vulnerabilities. Certificate inspection and DNS resolution also do not establish that a system is vulnerable.

Before production deployment, strengthen protections against DNS rebinding, validate resolved addresses at connection time, restrict destinations through an explicit allowlist, and add robust error handling and testing.

## Future Enhancements

Potential future development:

- Additional DNS record types (MX, TXT, NS, CNAME).
- Certificate chain and hostname validation reporting.
- Additional HTTP security configuration checks.
- Port and service inventory for explicitly authorized targets.
- JSON and HTML assessment report generation.
- Audit logging and assessment history.
- Integration with additional AI-compatible MCP clients.
- Automated unit and integration tests.

## Learning Outcomes

Through this project, I explored:

- Model Context Protocol architecture.
- Building custom MCP servers with Python.
- Exposing functions as AI-accessible tools.
- HTTP security configuration analysis.
- TLS certificate inspection.
- DNS and network programming.
- Structured tool inputs and outputs.
- Integrating cybersecurity utilities with AI applications.

## Author

**Balamurugan K.**

M.Sc. Computer Science & Technology | Cybersecurity

**Areas of Interest:** Network Security, Vulnerability Assessment, Penetration Testing, AI Security, and Security Automation.

## License

This project is distributed under the MIT License. See the `LICENSE` file for details.

---

**Disclaimer:** This project is developed for cybersecurity education, authorized testing, and research. The author is not responsible for misuse or unauthorized activity.
