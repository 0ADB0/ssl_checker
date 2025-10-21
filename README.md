# Project 11: Simple SSL Certificate Checker

## Description

This tool is a Python-based security utility that connects to a server over HTTPS (port 443) to fetch and analyze its SSL/TLS certificate. The "lock icon" in a browser is powered by these certificates, which provide two main functions:
1.  **Encryption:** Securing the connection between you and the server.
2.  **Identity:** Proving that the server you're talking to (e.g., `google.com`) is *actually* `google.com`.

This script mimics the first step a security analyst performs when assessing a web target: **verifying the certificate's identity and validity.**

## Features

* **Socket Connection:** Uses the built-in `socket` library to establish the initial TCP connection.
* **SSL "Wrapping":** Uses the built-in `ssl` library to "wrap" the standard socket into a secure SSL/TLS connection.
* **Certificate Fetching:** Uses `ssock.getpeercert()` to download the server's certificate (its "digital passport").
* **Intelligent Parsing:** Parses the complex certificate dictionary to extract the most critical, human-readable data:
    * **Subject:** Who the certificate was issued *to*.
    * **Issuer:** Which Certificate Authority (CA) *issued* it.
    * **Expiry Date:** When the certificate is no longer valid.
* **Validity Calculation:** Uses the `datetime` library to calculate the *number of days remaining* before the certificate expires and provides a clear `[OK]`, `[WARNING]`, or `[!!!] EXPIRED` status.

## How to Use

1.  **Prerequisites:** This tool uses only built-in Python libraries (`ssl`, `socket`, `datetime`). No installation is required.
2.  **Run the Script:**
    ```bash
    python ssl_checker.py
    ```
3.  **Enter a Target:** When prompted, enter a domain name.

## Example Usage and Output

*(Testing against `google.com`)*
--- SSL Certificate Checker Started --- Enter the target domain (e.g., google.com, biontech.de): google.com [+] Successfully connected to google.com on port 443

--- SSL Certificate Details --- Subject (Issued To): Common Name (CN): *.google.com Organization (O): Google LLC

Issuer (Issued By): Common Name (CN): GTS CA 1P5 Organization (O): Google Trust Services LLC

Validity: Expires On: Dec 1 08:15:51 2025 GMT [OK] STATUS: 406 days remaining.

--- Scan Finished ---


*(Testing against `expired.badssl.com`, an intentionally expired certificate)*
--- SSL Certificate Checker Started --- Enter the target domain (e.g., google.com, biontech.de): expired.badssl.com [ERROR] SSL Certificate VERIFICATION FAILED for expired.badssl.com. Reason: certificate has expired

--- Scan Finished ---

(Note: The script currently stops on verification failure. A more advanced version could bypass this to read the expired data.)