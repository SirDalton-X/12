import socket
import re
import math
import sys
from Crypto.Util.number import long_to_bytes

def connect_to_server(host, port):
    """Connect to the CTF server"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    return sock

def receive_until(sock, delimiter=b'\n'):
    """Receive data until delimiter"""
    data = b''
    while delimiter not in data:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
    return data.decode('utf-8', errors='ignore')

def parse_challenge(data):
    """Parse n and ct values from server output"""
    values = {}
    
    # Parse n1, n2, ct1, ct2, ct3, ct4 using regex
    patterns = {
        'n1': r'n1\s*=\s*(\d+)',
        'ct1': r'ct1\s*=\s*(\d+)',
        'ct2': r'ct2\s*=\s*(\d+)',
        'n2': r'n2\s*=\s*(\d+)',
        'ct3': r'ct3\s*=\s*(\d+)',
        'ct4': r'ct4\s*=\s*(\d+)',
    }
    
    for key, pattern in patterns.items():
        match = re.search(pattern, data)
        if match:
            values[key] = int(match.group(1))
            print(f"  Found {key}: {values[key]}")
    
    return values

def gcd(a, b):
    """Compute GCD using Euclidean algorithm"""
    while b:
        a, b = b, a % b
    return a

def is_perfect_square(n):
    """Check if n is perfect square"""
    if n < 0:
        return False, 0
    sqrt_n = int(math.isqrt(n))
    if sqrt_n * sqrt_n == n:
        return True, sqrt_n
    return False, 0

def solve_quadratic_congruence(c, n, myprime, max_k=1000):
    """
    Solve m*(m + myprime) ≡ c (mod n)
    Returns m if found, None otherwise
    """
    for k in range(max_k):
        # Compute discriminant: Δ = myprime² + 4*(c + k*n)
        delta = myprime * myprime + 4 * (c + k * n)
        
        is_square, sqrt_delta = is_perfect_square(delta)
        if is_square:
            # Try both roots
            for sign in [1, -1]:
                numerator = -myprime + sign * sqrt_delta
                
                # Check if numerator is even
                if numerator % 2 == 0:
                    m = numerator // 2
                    
                    # Ensure m is positive
                    if m < 0:
                        m = m % n
                    
                    # Verify solution
                    check = (m * (m + myprime)) % n
                    if check == c:
                        return m
    
    return None

def solve_challenge(values):
    """Solve the cryptographic challenge"""
    print("\n[*] Solving challenge...")
    
    # Extract values
    n1 = values['n1']
    n2 = values['n2']
    ct1 = values['ct1']
    ct3 = values['ct3']
    
    # Step 1: Compute myprime from GCD
    print("[*] Computing myprime...")
    g = gcd(n1 - 4, n2 - 4)
    print(f"    GCD = {g}")
    
    # The GCD should be 3 * myprime based on the prime structure
    if g % 3 == 0:
        myprime = g // 3
        print(f"    myprime = GCD/3 = {myprime}")
    else:
        myprime = g
        print(f"    myprime = {myprime}")
    
    # Step 2: Solve quadratic congruences
    print("[*] Solving quadratic congruences...")
    m1 = solve_quadratic_congruence(ct1, n1, myprime)
    if m1:
        print(f"    Found m1: {m1}")
    else:
        print("    Failed to find m1")
        return None
    
    m3 = solve_quadratic_congruence(ct3, n2, myprime)
    if m3:
        print(f"    Found m3: {m3}")
    else:
        print("    Failed to find m3")
        return None
    
    # Step 3: Assemble and decode flag
    print("[*] Assembling flag...")
    bytes1 = long_to_bytes(m1)
    bytes3 = long_to_bytes(m3)
    combined = bytes1 + bytes3
    
    print(f"    Combined bytes: {combined.hex()}")
    
    # Step 4: Try XOR keys (0-125)
    print("[*] Brute forcing XOR key...")
    for key in range(126):
        try:
            decoded = bytes([b ^ key for b in combined])
            decoded_str = decoded.decode('ascii')
            
            # Check if it matches flag pattern
            if decoded_str.startswith('FlagY{') and decoded_str.endswith('}'):
                print(f"    Found flag with XOR key {key}!")
                return decoded_str
        except:
            pass
    
    # If no XOR worked, try raw bytes
    try:
        flag = combined.decode('ascii')
        if flag.startswith('FlagY{'):
            print("    Found flag without XOR!")
            return flag
    except:
        pass
    
    return None

def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} HOST PORT")
        return

    HOST = sys.argv[1]
    PORT = int(sys.argv[2])
    
    print("=" * 60)
    print("Unstable Cipher CTF Network Solver")
    print("=" * 60)
    print(f"\n[*] Connecting to {HOST}:{PORT}...")
    
    try:
        # Connect to server
        sock = connect_to_server(HOST, PORT)
        print("[+] Connected successfully!")
        
        # Receive challenge data
        print("[*] Receiving challenge data...")
        data = ''
        
        # Keep receiving until we have all values
        while True:
            chunk = sock.recv(4096).decode('utf-8', errors='ignore')
            if not chunk:
                break
            data += chunk
            print(chunk, end='')  # Print server output
            
            # Check if we have all values
            if all(x in data for x in ['n1', 'n2', 'ct1', 'ct2', 'ct3', 'ct4']):
                break
        
        # Parse the challenge values
        print("\n[*] Parsing challenge values...")
        values = parse_challenge(data)
        
        if len(values) < 6:
            print("[-] Failed to parse all values from server")
            print("    Received data:")
            print(data)
            return
        
        # Solve the challenge
        flag = solve_challenge(values)
        
        if flag:
            print("\n" + "=" * 60)
            print(f"[+] SUCCESS! Flag: {flag}")
            print("=" * 60)
            
            # Try to send flag back to server if it's expecting it
            try:
                sock.send(flag.encode() + b'\n')
                response = sock.recv(1024).decode('utf-8', errors='ignore')
                print(f"\n[*] Server response: {response}")
            except:
                pass
        else:
            print("\n[-] Failed to solve challenge")
        
        sock.close()
        
    except Exception as e:
        print(f"[-] Error: {e}")
        print("\n[*] Troubleshooting tips:")
        print("    1. Check if the server is still running")
        print("    2. Verify the IP and port are correct")
        print("    3. Check your network connection")
        print("    4. The server might have a connection timeout")

if __name__ == "__main__":
    main()
