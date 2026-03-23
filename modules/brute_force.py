"""
Brute Force Attack Simulator

This module simulates brute force password cracking for EDUCATIONAL PURPOSES ONLY.

Security Concepts:

    Brute Force Attack:
        - Systematically tries every possible combination of characters
        - Guaranteed to find password eventually (given enough time)
        - Time complexity: O(R^L) where R = charset size, L = password length
    
    Character Sets:
        - Digits only (0-9): 10 possibilities per character
        - Lowercase (a-z): 26 possibilities
        - Mixed case (a-z, A-Z): 52 possibilities
        - Alphanumeric: 62 possibilities
        - Full charset (with symbols): 94+ possibilities
    
    Example - 6 character password:
        - Digits only: 10^6 = 1,000,000 combinations
        - Full charset: 94^6 = 689,869,781,056 combinations
    
    Why this matters:
        - Each additional character multiplies complexity by charset size
        - Each additional character type increases charset size
        - 8-char password with full charset: 6 quadrillion combinations

EDUCATIONAL DISCLAIMER:
    This simulator is intentionally NOT optimized to demonstrate concepts.
    Real attack tools use GPU acceleration, rainbow tables, and distributed computing.
    This tool should ONLY be used on hashes YOU created for learning purposes.
"""

import hashlib
import itertools
import time
import string
import sys
from typing import Generator, Optional, Callable, Dict
from datetime import timedelta

try:
    from tqdm import tqdm
    TQDM_AVAILABLE = True
except ImportError:
    TQDM_AVAILABLE = False


class BruteForceSimulator:
    """
    Educational brute force attack simulator.
    
    Demonstrates how brute force attacks work by trying all possible
    combinations of characters up to a specified length.
    
    WARNING: This is for educational purposes only!
    """
    
    # Predefined character sets
    CHARSETS = {
        'digits': string.digits,                           # 0-9
        'lowercase': string.ascii_lowercase,               # a-z
        'uppercase': string.ascii_uppercase,               # A-Z
        'letters': string.ascii_letters,                   # a-z, A-Z
        'alphanumeric': string.ascii_letters + string.digits,  # a-z, A-Z, 0-9
        'full': string.ascii_letters + string.digits + string.punctuation  # All printable
    }
    
    def __init__(self, callback: Callable = None):
        """
        Initialize the brute force simulator.
        
        Args:
            callback: Optional function called after each attempt
                     Signature: callback(attempt_count, current_guess)
        """
        self.callback = callback
        self.attempts = 0
        self.found = False
        self.found_password = None
        self.start_time = None
        self.end_time = None
    
    def _generate_combinations(self, charset: str, min_length: int, 
                                max_length: int) -> Generator[str, None, None]:
        """
        Generate all possible combinations for given charset and lengths.
        
        This is the core of brute force - systematically generating
        every possible password combination.
        
        Args:
            charset: Characters to use
            min_length: Minimum password length to try
            max_length: Maximum password length to try
            
        Yields:
            Password candidates
        """
        # Try each length from min to max
        for length in range(min_length, max_length + 1):
            # itertools.product generates cartesian product
            # Equivalent to nested for loops
            for combo in itertools.product(charset, repeat=length):
                yield ''.join(combo)
    
    def _hash_password(self, password: str, algorithm: str) -> str:
        """Hash a password using specified algorithm."""
        if algorithm == 'md5':
            return hashlib.md5(password.encode()).hexdigest()
        elif algorithm == 'sha256':
            return hashlib.sha256(password.encode()).hexdigest()
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
    
    def calculate_keyspace(self, charset: str, min_length: int, 
                           max_length: int) -> Dict:
        """
        Calculate the total number of possible combinations.
        
        Formula: Sum of (charset_size ^ length) for each length
        
        Args:
            charset: Character set to use
            min_length: Minimum length
            max_length: Maximum length
            
        Returns:
            Dictionary with keyspace calculations
        """
        charset_size = len(charset)
        total = 0
        breakdown = []
        
        for length in range(min_length, max_length + 1):
            combinations = charset_size ** length
            total += combinations
            breakdown.append({
                'length': length,
                'combinations': combinations,
                'formula': f'{charset_size}^{length} = {combinations:,}'
            })
        
        return {
            'charset_size': charset_size,
            'min_length': min_length,
            'max_length': max_length,
            'total_combinations': total,
            'breakdown': breakdown
        }
    
    def attack(self, target_hash: str, algorithm: str = 'md5',
               charset: str = 'digits', min_length: int = 1,
               max_length: int = 4, max_attempts: int = None,
               timeout_seconds: int = None, show_progress: bool = True) -> Dict:
        """
        Execute brute force attack on a hash.
        
        Args:
            target_hash: The hash to crack
            algorithm: Hash algorithm ('md5' or 'sha256')
            charset: Character set name or custom string
            min_length: Minimum password length to try
            max_length: Maximum password length to try
            max_attempts: Stop after this many attempts (optional)
            timeout_seconds: Stop after this many seconds (optional)
            show_progress: Show progress bar if tqdm available
            
        Returns:
            Dictionary with attack results
        """
        # Reset state
        self.attempts = 0
        self.found = False
        self.found_password = None
        self.start_time = time.time()
        self.end_time = None
        
        # Get charset
        if charset in self.CHARSETS:
            chars = self.CHARSETS[charset]
            charset_name = charset
        else:
            chars = charset
            charset_name = 'custom'
        
        # Calculate keyspace
        keyspace = self.calculate_keyspace(chars, min_length, max_length)
        total_combinations = keyspace['total_combinations']
        
        print(f"\n🔓 BRUTE FORCE ATTACK SIMULATION")
        print(f"{'=' * 50}")
        print(f"Target hash: {target_hash[:32]}...")
        print(f"Algorithm: {algorithm.upper()}")
        print(f"Charset: {charset_name} ({len(chars)} characters)")
        print(f"Length range: {min_length} - {max_length}")
        print(f"Total keyspace: {total_combinations:,} combinations")
        
        if max_attempts:
            print(f"Max attempts: {max_attempts:,}")
        if timeout_seconds:
            print(f"Timeout: {timeout_seconds} seconds")
        
        print(f"{'=' * 50}")
        print("\n⏳ Starting attack...")
        
        # Create generator
        generator = self._generate_combinations(chars, min_length, max_length)
        
        # Setup progress tracking
        if show_progress and TQDM_AVAILABLE:
            generator = tqdm(generator, total=total_combinations, 
                           desc="Attempting", unit=" pwd")
        
        target_hash_lower = target_hash.lower()
        
        try:
            for candidate in generator:
                self.attempts += 1
                
                # Hash the candidate
                candidate_hash = self._hash_password(candidate, algorithm)
                
                # Check for match
                if candidate_hash == target_hash_lower:
                    self.found = True
                    self.found_password = candidate
                    self.end_time = time.time()
                    break
                
                # Check limits
                if max_attempts and self.attempts >= max_attempts:
                    print(f"\n⚠️ Reached maximum attempts limit: {max_attempts:,}")
                    break
                
                if timeout_seconds:
                    elapsed = time.time() - self.start_time
                    if elapsed >= timeout_seconds:
                        print(f"\n⚠️ Timeout reached: {timeout_seconds} seconds")
                        break
                
                # Callback for custom progress handling
                if self.callback and self.attempts % 10000 == 0:
                    self.callback(self.attempts, candidate)
                    
        except KeyboardInterrupt:
            print("\n⚠️ Attack interrupted by user")
        
        if not self.end_time:
            self.end_time = time.time()
        
        elapsed = self.end_time - self.start_time
        rate = self.attempts / elapsed if elapsed > 0 else 0
        
        # Build results
        results = {
            'success': self.found,
            'password_found': self.found_password,
            'attempts': self.attempts,
            'time_elapsed': elapsed,
            'time_formatted': str(timedelta(seconds=int(elapsed))),
            'rate': rate,
            'rate_formatted': f'{rate:,.0f} attempts/sec',
            'keyspace_total': total_combinations,
            'keyspace_searched_percent': (self.attempts / total_combinations) * 100,
            'algorithm': algorithm,
            'charset': charset_name,
            'charset_size': len(chars)
        }
        
        return results
    
    def get_attack_report(self, results: Dict) -> str:
        """Generate formatted attack report."""
        report = []
        report.append("\n" + "=" * 55)
        report.append("        BRUTE FORCE ATTACK RESULTS")
        report.append("=" * 55)
        
        if results['success']:
            report.append(f"\n🎉 SUCCESS! Password cracked!")
            report.append(f"   Password: {results['password_found']}")
        else:
            report.append(f"\n❌ Password NOT found within limits")
        
        report.append(f"\n📊 ATTACK STATISTICS:")
        report.append(f"   Total attempts: {results['attempts']:,}")
        report.append(f"   Time elapsed: {results['time_formatted']}")
        report.append(f"   Attack speed: {results['rate_formatted']}")
        report.append(f"   Keyspace searched: {results['keyspace_searched_percent']:.2f}%")
        report.append(f"   Total keyspace: {results['keyspace_total']:,}")
        
        report.append(f"\n⚙️ ATTACK PARAMETERS:")
        report.append(f"   Algorithm: {results['algorithm'].upper()}")
        report.append(f"   Charset: {results['charset']} ({results['charset_size']} chars)")
        
        if results['success']:
            report.append(f"\n💡 SECURITY INSIGHT:")
            report.append(f"   This password was cracked in {results['time_formatted']}")
            report.append(f"   A longer password or larger charset would be harder to crack")
        
        report.append("\n" + "=" * 55)
        
        return '\n'.join(report)
    
    def demo_attack(self, password: str, algorithm: str = 'md5',
                   charset: str = 'digits', max_length: int = None) -> Dict:
        """
        Demo attack - hash a password and then crack it.
        
        Useful for demonstrating the attack process.
        
        Args:
            password: Password to hash and crack
            algorithm: Hash algorithm to use
            charset: Character set for attack
            max_length: Max length to try (defaults to password length + 1)
            
        Returns:
            Attack results
        """
        # Hash the password
        target_hash = self._hash_password(password, algorithm)
        
        # Set max_length if not specified
        if max_length is None:
            max_length = len(password) + 1
        
        print(f"\n🔐 Demo: Hashing password '{password}' with {algorithm.upper()}")
        print(f"   Hash: {target_hash}")
        
        # Run attack
        results = self.attack(
            target_hash=target_hash,
            algorithm=algorithm,
            charset=charset,
            max_length=max_length
        )
        
        return results


# Example usage
if __name__ == '__main__':
    simulator = BruteForceSimulator()
    
    # Demo: crack a simple numeric password
    print("\n" + "=" * 60)
    print("    BRUTE FORCE SIMULATOR DEMO")
    print("=" * 60)
    
    # Test with a short numeric password
    results = simulator.demo_attack(
        password='1234',
        algorithm='md5',
        charset='digits'
    )
    
    print(simulator.get_attack_report(results))
