import socket
import datetime
import sys
import ssl

def get_ssl_certificate_info(host_name, port=443):
    context = ssl.create_default_context()# Create a default SSL context. This uses standard, secure settings.
    try:
        with socket.create_connection((host_name,port),timeout=3) as sock:
            # 2. Wrap the socket with the SSL context
            # 'server_hostname' is crucial for SNI (Server Name Indication),
            # which allows one IP to host multiple SSL sites.
            with context.wrap_socket(sock, server_hostname=host_name) as ssock:
                print(f"[+] Successfully connected to {host_name} on port {port}")

                # 'getpeercert()' returns a very detailed dictionary
                cert = ssock.getpeercert()
                return cert
            
    except socket.timeout:
        print(f"[ERROR] Connection to {host_name} timed out.")
        return None
    except ssl.SSLCertVerificationError as e:
        print(f"[ERROR] SSL Certification failed for {host_name}")
        print(f"[+] Reasion : {e.strerror}")
        return None
    except socket.gaierror:
        print(f"[ERROR] Could not resolve hostname: {host_name}")
        return None
    except Exception as e:
        print(f"[ERROR] An unexpected error occurred: {e}")
        return None
    
def parse_certificate(cert_dict):
    """
    Parses the complex dictionary from getpeercert()
    into a clean, human-readable format.
    """
    if not cert_dict:
        return
    
    print("--- SSL Certificate Details ---")

    # 1. Parse the 'Subject' (Who the certificate is FOR)
    # 'subject' is a tuple of tuples, e.g., ((('countryName', 'US'),), (('CN', '*.google.com'),))
    # We convert it to a simple dictionary for easy reading.
    try:
        subject = dict(x[0] for x in cert_dict['subject'])
        print(f" Subject (Issued To): ")
        print(f"    Common Name(CN) : {subject.get('commonName','N/A')}")
        print(f"    Organization(O) : {subject.get('organizationName', 'N/A')}")

        # 2. Parse the 'Issuer' (Who the certificate is FROM)
        issuer = dict(x[0] for x in cert_dict['issuer'])
        print(f" Issuer(Issued By) :")
        print(f" Common Name (CN)  : {issuer.get('commonName', 'N/A')}")
        print(f" Organization (0)  : {issuer.get('organization', 'N/A')}")

        # 3. Parse Expiry Date and calculate days remaining
        expiry_date_str = cert_dict['notAfter']

        expiry_date = datetime.datetime.strptime(expiry_date_str, "%b %d %H:%M:%S %Y %Z")

        today = datetime.datetime.now()
        
        days_remaining = (expiry_date - today).days
        
        print(f"\n  Validity:")
        print(f"    Expires On: {expiry_date_str}")
        
        if days_remaining < 0:
            print(f"    [!!!] STATUS: EXPIRED {-days_remaining} days ago [!!!]")
        elif days_remaining < 30:
            print(f"    [!!] STATUS: Expires in {days_remaining} days (WARNING)")
        else:
            print(f"    [OK] STATUS: {days_remaining} days remaining.")
            
    except Exception as e:
        print(f"[ERROR] Failed to parse certificate details: {e}")
        print("Raw Certificate Data:")
        print(cert_dict)

if __name__ == "__main__":
    
    print("--- SSL Certificate Checker Started ---")
    
    try:
        target_host = input("Enter the target domain (e.g., google.com, biontech.de): ").strip()
        
        if not target_host:
            print("[ERROR] No target specified. Exiting.")
            sys.exit(1)
            
        certificate_data = get_ssl_certificate_info(target_host)
        
        if certificate_data:
            parse_certificate(certificate_data)
            
    except KeyboardInterrupt:
        print("\n[!] User interrupted the scan. Exiting.")
    
    print("\n--- Scan Finished ---")

    
