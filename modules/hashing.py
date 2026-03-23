"""
Hashing Module for Password Security Toolkit

This module demonstrates different hashing algorithms and their properties.

Security Concepts:
    
    Hash Functions: One-way mathematical functions that convert input to fixed-size output.
    
    Fast Hashes (MD5, SHA-256):
        - Designed for data integrity verification
        - NOT suitable for password storage
        - Can compute billions of hashes per second
        - Vulnerable to brute force and rainbow table attacks
    
    Slow Hashes (bcrypt, Argon2):
        - Specifically designed for password hashing
        - Intentionally slow to compute
        - Include salt to prevent rainbow table attacks
        - Cost factor can be adjusted to increase difficulty
    
    Salt: Random data added to password before hashing
        - Prevents identical passwords from having identical hashes
        - Defends against precomputed rainbow tables
    
    Why bcrypt is preferred:
        1. Built-in salt generation and storage
        2. Adjustable work factor (cost)
        3. Designed to be computationally expensive
        4. Battle-tested for decades

WARNING: MD5 and SHA-256 should NEVER be used for password storage in production!
         They are included here for educational comparison only.
"""

import hashlib
import time
import os
from typing import Dict, Tuple, Optional

# bcrypt may need to be installed: pip install bcrypt
try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False
    print("[WARNING] bcrypt not installed. Install with: pip install bcrypt")


class HashingModule:
    """
    Password hashing module supporting multiple algorithms.
    
    Supported algorithms:
        - MD5: Fast, 128-bit hash (INSECURE for passwords)
        - SHA-256: Fast, 256-bit hash (INSECURE for passwords)
        - bcrypt: Slow, secure password hash
    """
    
    # Default bcrypt cost factor (2^12 = 4096 iterations)
    # Higher = slower but more secure
    DEFAULT_BCRYPT_ROUNDS = 12
    
    def __init__(self):
        """Initialize the hashing module."""
        self.supported_algorithms = ['md5', 'sha256']
        if BCRYPT_AVAILABLE:
            self.supported_algorithms.append('bcrypt')
    
    def hash_md5(self, password: str) -> Dict:
        """
        Hash password using MD5.
        
        MD5 (Message Digest 5):
            - Output: 128 bits (32 hex characters)
            - Speed: ~10 billion hashes/sec on modern GPU
            - Status: BROKEN - Do NOT use for security
            
        Args:
            password: Plain text password
            
        Returns:
            Dictionary with hash and metadata
        """
        start_time = time.perf_counter()
        
        # Convert string to bytes and hash
        password_bytes = password.encode('utf-8')
        hash_object = hashlib.md5(password_bytes)
        hash_hex = hash_object.hexdigest()
        
        elapsed = time.perf_counter() - start_time
        
        return {
            'algorithm': 'MD5',
            'hash': hash_hex,
            'hash_length_bits': 128,
            'hash_length_hex': len(hash_hex),
            'time_seconds': elapsed,
            'time_display': f'{elapsed * 1000:.4f} ms',
            'salt_used': False,
            'security_rating': 'INSECURE ⚠️',
            'notes': 'MD5 is cryptographically broken. Never use for passwords!'
        }
    
    def hash_sha256(self, password: str) -> Dict:
        """
        Hash password using SHA-256.
        
        SHA-256 (Secure Hash Algorithm 256):
            - Output: 256 bits (64 hex characters)
            - Speed: ~5 billion hashes/sec on modern GPU
            - Status: Secure for data integrity, NOT for passwords
            
        Args:
            password: Plain text password
            
        Returns:
            Dictionary with hash and metadata
        """
        start_time = time.perf_counter()
        
        password_bytes = password.encode('utf-8')
        hash_object = hashlib.sha256(password_bytes)
        hash_hex = hash_object.hexdigest()
        
        elapsed = time.perf_counter() - start_time
        
        return {
            'algorithm': 'SHA-256',
            'hash': hash_hex,
            'hash_length_bits': 256,
            'hash_length_hex': len(hash_hex),
            'time_seconds': elapsed,
            'time_display': f'{elapsed * 1000:.4f} ms',
            'salt_used': False,
            'security_rating': 'NOT RECOMMENDED ⚠️',
            'notes': 'SHA-256 is too fast for password hashing. Use bcrypt instead.'
        }
    
    def hash_bcrypt(self, password: str, rounds: int = None) -> Dict:
        """
        Hash password using bcrypt.
        
        bcrypt:
            - Output: 60 character string (includes algorithm, cost, salt, hash)
            - Speed: Intentionally slow (~100-500 hashes/sec)
            - Status: SECURE - Recommended for password storage
            
        bcrypt output format:
            $2b$12$salt22characters.hash31characters
            │  │  └─ 22-char salt + 31-char hash
            │  └─ cost factor (2^12 = 4096 iterations)
            └─ algorithm version
            
        Args:
            password: Plain text password
            rounds: Cost factor (default 12, higher = slower)
            
        Returns:
            Dictionary with hash and metadata
        """
        if not BCRYPT_AVAILABLE:
            return {
                'algorithm': 'bcrypt',
                'error': 'bcrypt not installed',
                'hash': None,
                'notes': 'Install bcrypt with: pip install bcrypt'
            }
        
        rounds = rounds or self.DEFAULT_BCRYPT_ROUNDS
        start_time = time.perf_counter()
        
        password_bytes = password.encode('utf-8')
        
        # Generate salt and hash in one step
        # bcrypt.gensalt() creates a salt with the specified rounds
        salt = bcrypt.gensalt(rounds=rounds)
        hash_bytes = bcrypt.hashpw(password_bytes, salt)
        hash_string = hash_bytes.decode('utf-8')
        
        elapsed = time.perf_counter() - start_time
        
        # Parse bcrypt output
        parts = hash_string.split('$')
        
        return {
            'algorithm': 'bcrypt',
            'hash': hash_string,
            'hash_length_chars': len(hash_string),
            'time_seconds': elapsed,
            'time_display': f'{elapsed * 1000:.2f} ms',
            'salt_used': True,
            'salt': hash_string[7:29],  # Salt portion
            'rounds': rounds,
            'iterations': 2 ** rounds,
            'security_rating': 'SECURE ✅',
            'notes': f'bcrypt with {2**rounds:,} iterations. Secure for password storage.',
            'format_breakdown': {
                'version': parts[1] if len(parts) > 1 else 'unknown',
                'cost': parts[2] if len(parts) > 2 else 'unknown',
                'salt_and_hash': parts[3] if len(parts) > 3 else 'unknown'
            }
        }
    
    def hash_password(self, password: str, algorithm: str = 'bcrypt', **kwargs) -> Dict:
        """
        Hash password using specified algorithm.
        
        Args:
            password: Plain text password
            algorithm: 'md5', 'sha256', or 'bcrypt'
            **kwargs: Additional arguments for specific algorithms
            
        Returns:
            Dictionary with hash result and metadata
        """
        algorithm = algorithm.lower()
        
        if algorithm == 'md5':
            return self.hash_md5(password)
        elif algorithm in ('sha256', 'sha-256'):
            return self.hash_sha256(password)
        elif algorithm == 'bcrypt':
            return self.hash_bcrypt(password, **kwargs)
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}. Use: {self.supported_algorithms}")
    
    def verify_bcrypt(self, password: str, hash_string: str) -> Dict:
        """
        Verify a password against a bcrypt hash.
        
        This demonstrates how password verification works:
        1. Extract salt from stored hash
        2. Hash the input password with same salt
        3. Compare resulting hash with stored hash
        
        Args:
            password: Plain text password to verify
            hash_string: Stored bcrypt hash
            
        Returns:
            Dictionary with verification result
        """
        if not BCRYPT_AVAILABLE:
            return {
                'error': 'bcrypt not installed',
                'match': None
            }
        
        start_time = time.perf_counter()
        
        try:
            password_bytes = password.encode('utf-8')
            hash_bytes = hash_string.encode('utf-8')
            
            match = bcrypt.checkpw(password_bytes, hash_bytes)
            elapsed = time.perf_counter() - start_time
            
            return {
                'match': match,
                'result': 'Password MATCHES ✅' if match else 'Password does NOT match ❌',
                'verification_time': f'{elapsed * 1000:.2f} ms',
                'notes': 'bcrypt verification re-hashes with stored salt and compares'
            }
        except Exception as e:
            return {
                'error': str(e),
                'match': False
            }
    
    def compare_algorithms(self, password: str, iterations: int = 100) -> Dict:
        """
        Compare performance of different hashing algorithms.
        
        This demonstrates WHY fast hashes are dangerous for passwords:
        - Attackers can try billions of guesses per second with MD5/SHA
        - bcrypt intentionally slows this down
        
        Args:
            password: Test password
            iterations: Number of hash operations for timing
            
        Returns:
            Comparison results
        """
        results = {
            'password_length': len(password),
            'iterations': iterations,
            'algorithms': {}
        }
        
        # Test MD5
        start = time.perf_counter()
        for _ in range(iterations):
            hashlib.md5(password.encode()).hexdigest()
        md5_time = time.perf_counter() - start
        md5_per_sec = iterations / md5_time
        
        results['algorithms']['MD5'] = {
            'total_time': f'{md5_time * 1000:.2f} ms',
            'per_hash': f'{(md5_time / iterations) * 1000000:.2f} µs',
            'hashes_per_second': f'{md5_per_sec:,.0f}',
            'estimated_gpu_speed': '~10 billion/sec',
            'security': 'INSECURE'
        }
        
        # Test SHA-256
        start = time.perf_counter()
        for _ in range(iterations):
            hashlib.sha256(password.encode()).hexdigest()
        sha_time = time.perf_counter() - start
        sha_per_sec = iterations / sha_time
        
        results['algorithms']['SHA-256'] = {
            'total_time': f'{sha_time * 1000:.2f} ms',
            'per_hash': f'{(sha_time / iterations) * 1000000:.2f} µs',
            'hashes_per_second': f'{sha_per_sec:,.0f}',
            'estimated_gpu_speed': '~5 billion/sec',
            'security': 'NOT RECOMMENDED'
        }
        
        # Test bcrypt (fewer iterations due to slowness)
        if BCRYPT_AVAILABLE:
            bcrypt_iterations = min(5, iterations)
            start = time.perf_counter()
            for _ in range(bcrypt_iterations):
                bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=10))
            bcrypt_time = time.perf_counter() - start
            bcrypt_per_sec = bcrypt_iterations / bcrypt_time
            
            results['algorithms']['bcrypt'] = {
                'total_time': f'{bcrypt_time * 1000:.2f} ms',
                'per_hash': f'{(bcrypt_time / bcrypt_iterations) * 1000:.2f} ms',
                'hashes_per_second': f'{bcrypt_per_sec:.1f}',
                'estimated_gpu_speed': '~100/sec',
                'security': 'SECURE'
            }
        
        # Calculate how much slower bcrypt is
        if BCRYPT_AVAILABLE:
            slowdown = md5_per_sec / bcrypt_per_sec
            results['security_insight'] = (
                f'bcrypt is approximately {slowdown:,.0f}x slower than MD5. '
                f'This means attackers can try {slowdown:,.0f}x fewer passwords!'
            )
        
        return results
    
    def get_comparison_report(self, password: str) -> str:
        """Generate a formatted comparison report."""
        comparison = self.compare_algorithms(password)
        
        report = []
        report.append("\n" + "=" * 65)
        report.append("        HASHING ALGORITHM COMPARISON")
        report.append("=" * 65)
        report.append(f"\nTest password length: {comparison['password_length']} characters")
        report.append(f"Iterations per algorithm: {comparison['iterations']} (bcrypt: 5)")
        
        report.append("\n" + "-" * 65)
        report.append(f"{'Algorithm':<12} {'Time/Hash':<15} {'Hashes/sec':<18} {'Security'}")
        report.append("-" * 65)
        
        for algo, data in comparison['algorithms'].items():
            report.append(
                f"{algo:<12} {data['per_hash']:<15} {data['hashes_per_second']:<18} {data['security']}"
            )
        
        report.append("-" * 65)
        
        if 'security_insight' in comparison:
            report.append(f"\n💡 {comparison['security_insight']}")
        
        report.append("\n" + "=" * 65)
        
        return '\n'.join(report)
    
    def get_hash_report(self, password: str, algorithm: str) -> str:
        """Generate formatted hash report for a password."""
        result = self.hash_password(password, algorithm)
        
        masked = password[0] + '*' * (len(password) - 2) + password[-1] if len(password) > 2 else '***'
        
        report = []
        report.append("\n" + "=" * 70)
        report.append(f"        PASSWORD HASHING RESULT ({result['algorithm']})")
        report.append("=" * 70)
        report.append(f"\n📝 Input Password: {masked}")
        report.append(f"🔐 Algorithm: {result['algorithm']}")
        
        if result.get('error'):
            report.append(f"\n❌ Error: {result['error']}")
            report.append(f"   {result.get('notes', '')}")
        else:
            report.append(f"\n📤 Hash Output:")
            report.append(f"   {result['hash']}")
            report.append(f"\n⏱️  Time taken: {result['time_display']}")
            report.append(f"🧂 Salt used: {'Yes ✅' if result.get('salt_used') else 'No ❌'}")
            
            if result.get('salt'):
                report.append(f"🧂 Salt value: {result['salt']}")
            
            if result.get('rounds'):
                report.append(f"🔄 Rounds: {result['rounds']} ({result['iterations']:,} iterations)")
            
            report.append(f"\n🛡️  Security Rating: {result['security_rating']}")
            report.append(f"📌 Note: {result['notes']}")
        
        report.append("\n" + "=" * 70)
        
        return '\n'.join(report)


# Example usage
if __name__ == '__main__':
    hasher = HashingModule()
    
    test_password = "MySecurePassword123!"
    
    print(hasher.get_hash_report(test_password, 'md5'))
    print(hasher.get_hash_report(test_password, 'sha256'))
    print(hasher.get_hash_report(test_password, 'bcrypt'))
    print(hasher.get_comparison_report(test_password))
