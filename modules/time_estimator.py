"""
Time-to-Crack Estimator Module

This module estimates how long it would take to crack a password
using various attack methods and hardware configurations.

Security Concepts:

    Crack Time Calculation:
        Time = (Possible Combinations) / (Guesses per Second)
        
    Combinations Formula:
        Combinations = Charset_Size ^ Password_Length
        
    Variables affecting crack time:
        1. Password length (exponential impact)
        2. Character set size (exponential impact)
        3. Attack speed (hardware dependent)
        4. Hash algorithm (bcrypt is 10000x slower than MD5)

    Example Hardware Speeds (approximate):
        CPU (single core):
            - MD5: ~100 million/sec
            - SHA-256: ~50 million/sec
            - bcrypt: ~100/sec
            
        GPU (high-end):
            - MD5: ~40 billion/sec
            - SHA-256: ~10 billion/sec
            - bcrypt: ~100,000/sec
            
        GPU Cluster:
            - MD5: ~200 billion/sec
            - SHA-256: ~50 billion/sec
            - bcrypt: ~500,000/sec

    Password Complexity Examples:
        8 char, digits only: 10^8 = 100 million (instant on GPU)
        8 char, lowercase: 26^8 = 208 billion (5 sec on GPU)
        8 char, full charset: 94^8 = 6 quadrillion (years)
        12 char, full charset: 94^12 = virtually uncrackable

IMPORTANT: These are ESTIMATES. Actual times vary based on:
    - Specific hardware used
    - Attack optimizations
    - Password patterns (may be guessed earlier)
    - Distributed computing resources
"""

import math
from typing import Dict, Tuple, Optional


class CrackTimeEstimator:
    """
    Estimates password crack times based on various parameters.
    
    Provides educational insights into password security by
    calculating theoretical crack times.
    """
    
    # Attack speed presets (guesses per second)
    # These are conservative estimates for educational purposes
    ATTACK_SPEEDS = {
        'cpu_slow': {
            'name': 'CPU (Single Core)',
            'md5': 1e8,        # 100 million
            'sha256': 5e7,     # 50 million
            'bcrypt': 100      # 100
        },
        'cpu_fast': {
            'name': 'CPU (Multi-Core, Optimized)',
            'md5': 1e9,        # 1 billion
            'sha256': 5e8,     # 500 million
            'bcrypt': 1000     # 1000
        },
        'gpu_single': {
            'name': 'GPU (Single, High-End)',
            'md5': 40e9,       # 40 billion
            'sha256': 10e9,    # 10 billion
            'bcrypt': 1e5      # 100,000
        },
        'gpu_cluster': {
            'name': 'GPU Cluster (8 GPUs)',
            'md5': 200e9,      # 200 billion
            'sha256': 50e9,    # 50 billion
            'bcrypt': 5e5      # 500,000
        },
        'nation_state': {
            'name': 'Nation-State Resources',
            'md5': 1e12,       # 1 trillion
            'sha256': 5e11,    # 500 billion
            'bcrypt': 1e6      # 1 million
        }
    }
    
    # Charset definitions
    CHARSETS = {
        'digits': {
            'name': 'Digits only (0-9)',
            'size': 10,
            'example': '0-9'
        },
        'lowercase': {
            'name': 'Lowercase letters',
            'size': 26,
            'example': 'a-z'
        },
        'letters': {
            'name': 'Mixed case letters',
            'size': 52,
            'example': 'a-z, A-Z'
        },
        'alphanumeric': {
            'name': 'Alphanumeric',
            'size': 62,
            'example': 'a-z, A-Z, 0-9'
        },
        'full': {
            'name': 'Full charset (with symbols)',
            'size': 94,
            'example': 'a-z, A-Z, 0-9, !@#$%...'
        }
    }
    
    # Time unit conversions
    TIME_UNITS = [
        ('microseconds', 1e-6),
        ('milliseconds', 1e-3),
        ('seconds', 1),
        ('minutes', 60),
        ('hours', 3600),
        ('days', 86400),
        ('weeks', 604800),
        ('months', 2592000),    # 30 days
        ('years', 31536000),    # 365 days
        ('decades', 315360000),
        ('centuries', 3153600000),
        ('millennia', 31536000000),
        ('million years', 3.1536e13),
        ('billion years', 3.1536e16),
        ('trillion years', 3.1536e19),
        ('age of universe', 4.35e17)  # ~13.8 billion years
    ]
    
    def __init__(self):
        """Initialize the estimator."""
        pass
    
    def calculate_keyspace(self, charset_size: int, length: int) -> int:
        """
        Calculate total number of possible combinations.
        
        Formula: keyspace = charset_size ^ length
        
        Args:
            charset_size: Number of possible characters
            length: Password length
            
        Returns:
            Total number of possible combinations
        """
        return charset_size ** length
    
    def calculate_entropy(self, charset_size: int, length: int) -> float:
        """
        Calculate password entropy in bits.
        
        Formula: entropy = length × log₂(charset_size)
        
        Args:
            charset_size: Number of possible characters
            length: Password length
            
        Returns:
            Entropy in bits
        """
        if charset_size <= 0 or length <= 0:
            return 0
        return length * math.log2(charset_size)
    
    def format_time(self, seconds: float) -> str:
        """
        Convert seconds to human-readable time format.
        
        Args:
            seconds: Time in seconds
            
        Returns:
            Human-readable time string
        """
        if seconds < 0:
            return "Invalid (negative time)"
        
        if seconds == 0:
            return "Instant"
        
        if seconds == float('inf'):
            return "Virtually infinite"
        
        # Find the most appropriate unit
        for i, (unit_name, unit_seconds) in enumerate(self.TIME_UNITS):
            if seconds < unit_seconds * 1000 or i == len(self.TIME_UNITS) - 1:
                value = seconds / unit_seconds
                if value < 0.01:
                    return f"< 0.01 {unit_name}"
                elif value >= 1000 and i < len(self.TIME_UNITS) - 1:
                    continue
                else:
                    if value >= 100:
                        return f"~{value:,.0f} {unit_name}"
                    elif value >= 10:
                        return f"~{value:,.1f} {unit_name}"
                    else:
                        return f"~{value:,.2f} {unit_name}"
        
        # Fallback for extremely large numbers
        return f"> {seconds:.2e} seconds"
    
    def format_number(self, num: float) -> str:
        """Format large numbers with scientific notation if needed."""
        if num >= 1e15:
            return f"{num:.2e}"
        elif num >= 1e9:
            return f"{num / 1e9:.2f} billion"
        elif num >= 1e6:
            return f"{num / 1e6:.2f} million"
        elif num >= 1000:
            return f"{num:,.0f}"
        else:
            return f"{num:.2f}"
    
    def estimate_crack_time(self, charset_size: int = None, 
                           charset: str = None,
                           length: int = 8,
                           hash_type: str = 'md5',
                           attack_speed: str = 'gpu_single',
                           custom_speed: float = None) -> Dict:
        """
        Estimate time to crack a password.
        
        Args:
            charset_size: Number of possible characters (direct)
            charset: Charset preset name
            length: Password length
            hash_type: Hash algorithm ('md5', 'sha256', 'bcrypt')
            attack_speed: Speed preset name
            custom_speed: Custom guesses per second
            
        Returns:
            Dictionary with crack time estimates
        """
        # Determine charset size
        if charset_size is None:
            if charset and charset in self.CHARSETS:
                charset_size = self.CHARSETS[charset]['size']
                charset_name = self.CHARSETS[charset]['name']
            else:
                charset_size = 94  # Default to full charset
                charset_name = 'Full charset'
        else:
            charset_name = f'Custom ({charset_size} chars)'
        
        # Calculate keyspace
        keyspace = self.calculate_keyspace(charset_size, length)
        entropy = self.calculate_entropy(charset_size, length)
        
        # Get attack speed
        if custom_speed:
            speed = custom_speed
            speed_name = f'Custom ({self.format_number(custom_speed)}/sec)'
        elif attack_speed in self.ATTACK_SPEEDS:
            speed_config = self.ATTACK_SPEEDS[attack_speed]
            speed = speed_config.get(hash_type.lower(), 1e9)
            speed_name = speed_config['name']
        else:
            speed = 1e9
            speed_name = 'Default (1 billion/sec)'
        
        # Calculate time
        # Average case: we find password after trying half the keyspace
        average_time = keyspace / (2 * speed)
        worst_time = keyspace / speed
        
        # Calculate for all attack speeds
        all_estimates = {}
        for preset_name, preset_config in self.ATTACK_SPEEDS.items():
            preset_speed = preset_config.get(hash_type.lower(), 1e9)
            avg_time = keyspace / (2 * preset_speed)
            all_estimates[preset_name] = {
                'name': preset_config['name'],
                'speed': self.format_number(preset_speed) + '/sec',
                'average_time': self.format_time(avg_time),
                'worst_time': self.format_time(keyspace / preset_speed)
            }
        
        return {
            'password_length': length,
            'charset': charset_name,
            'charset_size': charset_size,
            'keyspace': keyspace,
            'keyspace_formatted': self.format_number(keyspace),
            'entropy_bits': round(entropy, 2),
            'hash_type': hash_type.upper(),
            'attack_hardware': speed_name,
            'attack_speed': self.format_number(speed) + '/sec',
            'average_crack_time': self.format_time(average_time),
            'worst_crack_time': self.format_time(worst_time),
            'average_time_seconds': average_time,
            'worst_time_seconds': worst_time,
            'all_hardware_estimates': all_estimates
        }
    
    def estimate_from_password(self, password: str, 
                               hash_type: str = 'md5',
                               attack_speed: str = 'gpu_single') -> Dict:
        """
        Estimate crack time for a specific password.
        
        Analyzes the password to determine charset and length.
        
        Args:
            password: The password to analyze
            hash_type: Hash algorithm
            attack_speed: Speed preset
            
        Returns:
            Crack time estimates
        """
        import re
        
        # Analyze password charset
        has_lower = bool(re.search(r'[a-z]', password))
        has_upper = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_symbol = bool(re.search(r'[^a-zA-Z0-9]', password))
        
        # Calculate charset size
        charset_size = 0
        charset_parts = []
        
        if has_lower:
            charset_size += 26
            charset_parts.append('lowercase')
        if has_upper:
            charset_size += 26
            charset_parts.append('uppercase')
        if has_digit:
            charset_size += 10
            charset_parts.append('digits')
        if has_symbol:
            charset_size += 32
            charset_parts.append('symbols')
        
        if charset_size == 0:
            charset_size = 26  # Default to lowercase
        
        # Get estimate
        result = self.estimate_crack_time(
            charset_size=charset_size,
            length=len(password),
            hash_type=hash_type,
            attack_speed=attack_speed
        )
        
        result['password_analysis'] = {
            'length': len(password),
            'has_lowercase': has_lower,
            'has_uppercase': has_upper,
            'has_digits': has_digit,
            'has_symbols': has_symbol,
            'charset_parts': charset_parts
        }
        
        return result
    
    def get_estimate_report(self, password: str = None, 
                           charset: str = None,
                           length: int = None,
                           hash_type: str = 'md5') -> str:
        """
        Generate a formatted crack time report.
        
        Args:
            password: Password to analyze (optional)
            charset: Charset preset (if no password)
            length: Password length (if no password)
            hash_type: Hash algorithm
            
        Returns:
            Formatted report string
        """
        if password:
            result = self.estimate_from_password(password, hash_type)
            masked = password[0] + '*' * (len(password) - 2) + password[-1] if len(password) > 2 else '***'
        else:
            result = self.estimate_crack_time(
                charset=charset or 'full',
                length=length or 8,
                hash_type=hash_type
            )
            masked = None
        
        report = []
        report.append("\n" + "=" * 65)
        report.append("        TIME-TO-CRACK ESTIMATION REPORT")
        report.append("=" * 65)
        
        if masked:
            report.append(f"\n📝 Password: {masked}")
        
        report.append(f"\n📊 PASSWORD CHARACTERISTICS:")
        report.append(f"   Length: {result['password_length']} characters")
        report.append(f"   Character set: {result['charset']}")
        report.append(f"   Charset size: {result['charset_size']} possible characters")
        report.append(f"   Total combinations: {result['keyspace_formatted']}")
        report.append(f"   Entropy: {result['entropy_bits']} bits")
        
        report.append(f"\n🔐 HASH ALGORITHM: {result['hash_type']}")
        
        report.append(f"\n⏱️  CRACK TIME ESTIMATES:")
        report.append(f"\n   {'Hardware':<35} {'Average':<20} {'Maximum'}")
        report.append(f"   {'-' * 75}")
        
        for preset, data in result['all_hardware_estimates'].items():
            report.append(
                f"   {data['name']:<35} {data['average_time']:<20} {data['worst_time']}"
            )
        
        # Security assessment
        report.append(f"\n💡 SECURITY ASSESSMENT:")
        entropy = result['entropy_bits']
        
        if entropy < 28:
            assessment = "🚨 VERY WEAK - Can be cracked instantly"
            recommendation = "Increase length to 12+ chars and add all character types"
        elif entropy < 36:
            assessment = "⚠️ WEAK - Can be cracked in minutes to hours"
            recommendation = "Add more character variety and increase length"
        elif entropy < 50:
            assessment = "⚡ MODERATE - May resist casual attacks"
            recommendation = "Consider increasing length for sensitive accounts"
        elif entropy < 70:
            assessment = "👍 GOOD - Resistant to most attacks"
            recommendation = "Acceptable for most purposes"
        elif entropy < 100:
            assessment = "✅ STRONG - Very secure"
            recommendation = "Excellent password strength"
        else:
            assessment = "💪 VERY STRONG - Practically uncrackable"
            recommendation = "Maximum security achieved"
        
        report.append(f"   {assessment}")
        report.append(f"   Recommendation: {recommendation}")
        
        # Fun facts
        report.append(f"\n📌 CONTEXT:")
        avg_seconds = result['average_time_seconds']
        
        if avg_seconds < 1:
            report.append(f"   This password can be cracked before you blink!")
        elif avg_seconds < 3600:
            report.append(f"   An attacker could crack this during a coffee break.")
        elif avg_seconds < 86400:
            report.append(f"   Could be cracked within a work day.")
        elif avg_seconds < 31536000:
            report.append(f"   Would take dedicated effort but is feasible.")
        elif avg_seconds < 3.1536e13:
            report.append(f"   Safe from individual attackers, but not nation-states.")
        else:
            report.append(f"   Would outlast human civilization to crack!")
        
        report.append("\n" + "=" * 65)
        
        return '\n'.join(report)
    
    def compare_passwords(self, passwords: list, hash_type: str = 'md5') -> str:
        """
        Compare crack times for multiple passwords.
        
        Args:
            passwords: List of passwords to compare
            hash_type: Hash algorithm
            
        Returns:
            Comparison report
        """
        report = []
        report.append("\n" + "=" * 80)
        report.append("        PASSWORD CRACK TIME COMPARISON")
        report.append("=" * 80)
        report.append(f"\nHash algorithm: {hash_type.upper()}")
        report.append(f"Attack hardware: GPU (Single, High-End)")
        
        report.append(f"\n{'Password':<25} {'Length':<8} {'Charset':<12} {'Entropy':<10} {'Crack Time'}")
        report.append("-" * 80)
        
        for pwd in passwords:
            result = self.estimate_from_password(pwd, hash_type)
            masked = pwd[0] + '*' * min(len(pwd) - 2, 10) + pwd[-1] if len(pwd) > 2 else '***'
            report.append(
                f"{masked:<25} {result['password_length']:<8} "
                f"{result['charset_size']:<12} {result['entropy_bits']:<10} "
                f"{result['average_crack_time']}"
            )
        
        report.append("\n" + "=" * 80)
        
        return '\n'.join(report)


# Example usage
if __name__ == '__main__':
    estimator = CrackTimeEstimator()
    
    # Test with various passwords
    test_passwords = [
        '1234',
        'password',
        'Password1',
        'MyP@ssw0rd!',
        'correct-horse-battery-staple'
    ]
    
    print(estimator.compare_passwords(test_passwords))
    
    # Detailed report for one password
    print(estimator.get_estimate_report(password='MySecureP@ss123!'))
