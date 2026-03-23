"""
Password Strength Analyzer Module

This module evaluates password security based on multiple criteria:
- Length analysis
- Character variety (entropy calculation)
- Pattern detection
- Common password checking

Security Concepts:
    Entropy: A measure of password unpredictability. Higher entropy = harder to crack.
    Formula: E = L × log2(R) where L = length, R = character set size
    
    Character Sets:
    - Lowercase (a-z): 26 characters
    - Uppercase (A-Z): 26 characters  
    - Digits (0-9): 10 characters
    - Symbols (!@#$...): ~32 characters
    
    Combined: 26 + 26 + 10 + 32 = 94 possible characters
"""

import re
import math
import os
from typing import Dict, List, Tuple
from pathlib import Path


class PasswordStrengthAnalyzer:
    """
    Comprehensive password strength analyzer.
    
    Evaluates passwords based on:
    - Length requirements
    - Character diversity
    - Entropy calculation
    - Common pattern detection
    - Leaked password database checking
    """
    
    # Keyboard patterns to detect sequential key presses
    KEYBOARD_PATTERNS = [
        'qwerty', 'qwertyuiop', 'asdfgh', 'asdfghjkl', 'zxcvbn', 'zxcvbnm',
        'qazwsx', '1qaz2wsx', 'qweasdzxc', '1q2w3e4r', '1q2w3e', 'zaq12wsx',
        '!qaz@wsx', 'qweasd', 'asdzxc'
    ]
    
    # Common sequential patterns
    SEQUENTIAL_PATTERNS = [
        '012345', '123456', '234567', '345678', '456789', '567890',
        '987654', '876543', '765432', '654321', '543210',
        'abcdef', 'bcdefg', 'cdefgh', 'defghi',
        'fedcba', 'gfedcb', 'hgfedc'
    ]
    
    # Common substitution patterns (leet speak)
    LEET_SUBSTITUTIONS = {
        '4': 'a', '@': 'a', '8': 'b', '3': 'e', '1': 'i', 
        '!': 'i', '0': 'o', '5': 's', '$': 's', '7': 't'
    }
    
    def __init__(self, common_passwords_file: str = None):
        """
        Initialize the analyzer with optional common passwords file.
        
        Args:
            common_passwords_file: Path to file containing common passwords
        """
        self.common_passwords = set()
        
        # Load common passwords from file
        if common_passwords_file is None:
            # Default path relative to this module
            module_dir = Path(__file__).parent.parent
            common_passwords_file = module_dir / 'data' / 'common_passwords.txt'
        
        self._load_common_passwords(common_passwords_file)
    
    def _load_common_passwords(self, filepath: str) -> None:
        """Load common passwords from file into memory."""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                for line in f:
                    password = line.strip().lower()
                    if password and not password.startswith('#'):
                        self.common_passwords.add(password)
            print(f"[INFO] Loaded {len(self.common_passwords)} common passwords")
        except FileNotFoundError:
            print(f"[WARNING] Common passwords file not found: {filepath}")
        except Exception as e:
            print(f"[ERROR] Failed to load common passwords: {e}")
    
    def analyze(self, password: str) -> Dict:
        """
        Perform comprehensive password analysis.
        
        Args:
            password: The password to analyze
            
        Returns:
            Dictionary containing analysis results
        """
        results = {
            'password_length': len(password),
            'character_analysis': self._analyze_characters(password),
            'entropy': self._calculate_entropy(password),
            'patterns_found': self._detect_patterns(password),
            'is_common': self._check_common_password(password),
            'strength_score': 0,
            'strength_label': '',
            'recommendations': []
        }
        
        # Calculate overall strength score (0-100)
        results['strength_score'] = self._calculate_strength_score(results)
        results['strength_label'] = self._get_strength_label(results['strength_score'])
        results['recommendations'] = self._generate_recommendations(results)
        
        return results
    
    def _analyze_characters(self, password: str) -> Dict:
        """
        Analyze character composition of password.
        
        Returns breakdown of character types used.
        """
        analysis = {
            'has_lowercase': bool(re.search(r'[a-z]', password)),
            'has_uppercase': bool(re.search(r'[A-Z]', password)),
            'has_digits': bool(re.search(r'\d', password)),
            'has_symbols': bool(re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?`~]', password)),
            'lowercase_count': len(re.findall(r'[a-z]', password)),
            'uppercase_count': len(re.findall(r'[A-Z]', password)),
            'digit_count': len(re.findall(r'\d', password)),
            'symbol_count': len(re.findall(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?`~]', password)),
            'charset_size': 0,
            'variety_score': 0
        }
        
        # Calculate charset size based on character types present
        charset_size = 0
        variety = 0
        
        if analysis['has_lowercase']:
            charset_size += 26
            variety += 1
        if analysis['has_uppercase']:
            charset_size += 26
            variety += 1
        if analysis['has_digits']:
            charset_size += 10
            variety += 1
        if analysis['has_symbols']:
            charset_size += 32
            variety += 1
            
        analysis['charset_size'] = charset_size
        analysis['variety_score'] = variety
        
        return analysis
    
    def _calculate_entropy(self, password: str) -> Dict:
        """
        Calculate password entropy.
        
        Entropy Formula: E = L × log2(R)
        where:
            L = password length
            R = size of character set (pool size)
            
        Higher entropy = more secure password
        
        Entropy Guidelines:
            < 28 bits: Very Weak
            28-35 bits: Weak
            36-59 bits: Reasonable
            60-127 bits: Strong
            128+ bits: Very Strong
        """
        length = len(password)
        char_analysis = self._analyze_characters(password)
        charset_size = char_analysis['charset_size']
        
        if charset_size == 0 or length == 0:
            return {'bits': 0, 'description': 'No entropy (empty or invalid)'}
        
        # Calculate entropy in bits
        entropy_bits = length * math.log2(charset_size)
        
        # Determine entropy quality
        if entropy_bits < 28:
            description = 'Very Weak - Easily cracked in seconds'
        elif entropy_bits < 36:
            description = 'Weak - Can be cracked in minutes to hours'
        elif entropy_bits < 60:
            description = 'Reasonable - May take days to weeks to crack'
        elif entropy_bits < 128:
            description = 'Strong - Would take years to crack'
        else:
            description = 'Very Strong - Practically uncrackable'
            
        return {
            'bits': round(entropy_bits, 2),
            'charset_size': charset_size,
            'length': length,
            'formula': f'{length} × log₂({charset_size}) = {entropy_bits:.2f} bits',
            'description': description
        }
    
    def _detect_patterns(self, password: str) -> List[Dict]:
        """
        Detect common weak patterns in password.
        
        Checks for:
        - Keyboard patterns (qwerty, etc.)
        - Sequential characters (123456, abcdef)
        - Repeated characters (aaa, 111)
        - Common words with leet speak
        """
        patterns_found = []
        password_lower = password.lower()
        
        # Check keyboard patterns
        for pattern in self.KEYBOARD_PATTERNS:
            if pattern in password_lower:
                patterns_found.append({
                    'type': 'keyboard_pattern',
                    'pattern': pattern,
                    'severity': 'high',
                    'message': f'Contains keyboard pattern: "{pattern}"'
                })
        
        # Check sequential patterns
        for pattern in self.SEQUENTIAL_PATTERNS:
            if pattern in password_lower:
                patterns_found.append({
                    'type': 'sequential',
                    'pattern': pattern,
                    'severity': 'high',
                    'message': f'Contains sequential pattern: "{pattern}"'
                })
        
        # Check for repeated characters (3+ consecutive same char)
        repeated = re.findall(r'(.)\1{2,}', password)
        for char in repeated:
            patterns_found.append({
                'type': 'repetition',
                'pattern': char * 3 + '+',
                'severity': 'medium',
                'message': f'Contains repeated character: "{char}"'
            })
        
        # Check for date patterns (YYYY, MMDD, etc.)
        date_patterns = re.findall(r'(19|20)\d{2}', password)
        for date in date_patterns:
            patterns_found.append({
                'type': 'date',
                'pattern': date,
                'severity': 'medium',
                'message': f'Contains what looks like a year: "{date}..."'
            })
        
        # Check if password is mostly the same character
        if len(password) > 0:
            most_common = max(set(password_lower), key=password_lower.count)
            if password_lower.count(most_common) > len(password) * 0.6:
                patterns_found.append({
                    'type': 'low_variety',
                    'pattern': most_common,
                    'severity': 'high',
                    'message': f'Password dominated by character: "{most_common}"'
                })
        
        return patterns_found
    
    def _check_common_password(self, password: str) -> Dict:
        """
        Check if password is in common leaked passwords list.
        
        Also checks leet-speak variations.
        """
        password_lower = password.lower()
        
        # Direct check
        if password_lower in self.common_passwords:
            return {
                'is_common': True,
                'match_type': 'exact',
                'message': 'Password found in common leaked passwords database!'
            }
        
        # Check leet-speak conversion
        deleet = password_lower
        for leet, normal in self.LEET_SUBSTITUTIONS.items():
            deleet = deleet.replace(leet, normal)
        
        if deleet in self.common_passwords and deleet != password_lower:
            return {
                'is_common': True,
                'match_type': 'leet_variation',
                'original': password_lower,
                'decoded': deleet,
                'message': f'Password is a leet-speak variation of common password: "{deleet}"'
            }
        
        return {
            'is_common': False,
            'match_type': None,
            'message': 'Password not found in common passwords database'
        }
    
    def _calculate_strength_score(self, results: Dict) -> int:
        """
        Calculate overall strength score (0-100).
        
        Scoring breakdown:
        - Length: up to 25 points
        - Character variety: up to 25 points
        - Entropy: up to 25 points
        - No patterns/common: up to 25 points
        """
        score = 0
        
        # Length score (up to 25 points)
        length = results['password_length']
        if length >= 16:
            score += 25
        elif length >= 12:
            score += 20
        elif length >= 10:
            score += 15
        elif length >= 8:
            score += 10
        elif length >= 6:
            score += 5
        
        # Character variety score (up to 25 points)
        variety = results['character_analysis']['variety_score']
        score += variety * 6.25  # 4 types = 25 points
        
        # Entropy score (up to 25 points)
        entropy = results['entropy']['bits']
        if entropy >= 80:
            score += 25
        elif entropy >= 60:
            score += 20
        elif entropy >= 45:
            score += 15
        elif entropy >= 30:
            score += 10
        elif entropy >= 20:
            score += 5
        
        # Pattern/Common password penalties
        pattern_penalty = len(results['patterns_found']) * 5
        score -= min(pattern_penalty, 15)  # Max 15 point penalty
        
        if results['is_common']['is_common']:
            score -= 25  # Heavy penalty for common passwords
        
        return max(0, min(100, int(score)))
    
    def _get_strength_label(self, score: int) -> str:
        """Convert numeric score to strength label."""
        if score >= 80:
            return 'STRONG 💪'
        elif score >= 60:
            return 'GOOD 👍'
        elif score >= 40:
            return 'MEDIUM ⚠️'
        elif score >= 20:
            return 'WEAK ⚡'
        else:
            return 'VERY WEAK 🚨'
    
    def _generate_recommendations(self, results: Dict) -> List[str]:
        """Generate actionable recommendations to improve password."""
        recommendations = []
        
        # Length recommendations
        if results['password_length'] < 12:
            recommendations.append('🔹 Increase length to at least 12 characters')
        
        # Character variety recommendations
        char_analysis = results['character_analysis']
        if not char_analysis['has_uppercase']:
            recommendations.append('🔹 Add uppercase letters (A-Z)')
        if not char_analysis['has_lowercase']:
            recommendations.append('🔹 Add lowercase letters (a-z)')
        if not char_analysis['has_digits']:
            recommendations.append('🔹 Add numbers (0-9)')
        if not char_analysis['has_symbols']:
            recommendations.append('🔹 Add special characters (!@#$%^&*)')
        
        # Pattern warnings
        if results['patterns_found']:
            recommendations.append('🔹 Remove predictable patterns')
        
        # Common password warning
        if results['is_common']['is_common']:
            recommendations.append('🔹 CRITICAL: Choose a completely different password!')
        
        # Entropy recommendation
        if results['entropy']['bits'] < 50:
            recommendations.append('🔹 Consider using a passphrase (multiple random words)')
        
        if not recommendations:
            recommendations.append('✅ Your password meets security best practices!')
        
        return recommendations
    
    def get_detailed_report(self, password: str) -> str:
        """
        Generate a detailed human-readable report.
        
        Args:
            password: Password to analyze
            
        Returns:
            Formatted string report
        """
        results = self.analyze(password)
        masked = password[0] + '*' * (len(password) - 2) + password[-1] if len(password) > 2 else '***'
        
        report = []
        report.append("\n" + "=" * 60)
        report.append("        PASSWORD STRENGTH ANALYSIS REPORT")
        report.append("=" * 60)
        report.append(f"\n📝 Password: {masked} ({results['password_length']} characters)")
        report.append(f"🏆 Strength: {results['strength_label']} ({results['strength_score']}/100)")
        
        # Entropy Section
        report.append("\n" + "-" * 40)
        report.append("📊 ENTROPY ANALYSIS")
        report.append("-" * 40)
        report.append(f"   Bits of entropy: {results['entropy']['bits']}")
        report.append(f"   Calculation: {results['entropy']['formula']}")
        report.append(f"   Assessment: {results['entropy']['description']}")
        
        # Character Analysis Section
        report.append("\n" + "-" * 40)
        report.append("🔤 CHARACTER COMPOSITION")
        report.append("-" * 40)
        char = results['character_analysis']
        report.append(f"   Lowercase (a-z): {'✅' if char['has_lowercase'] else '❌'} ({char['lowercase_count']} chars)")
        report.append(f"   Uppercase (A-Z): {'✅' if char['has_uppercase'] else '❌'} ({char['uppercase_count']} chars)")
        report.append(f"   Digits (0-9):    {'✅' if char['has_digits'] else '❌'} ({char['digit_count']} chars)")
        report.append(f"   Symbols (!@#):   {'✅' if char['has_symbols'] else '❌'} ({char['symbol_count']} chars)")
        report.append(f"   Character pool:  {char['charset_size']} possible characters")
        
        # Pattern Detection Section
        report.append("\n" + "-" * 40)
        report.append("🔍 PATTERN DETECTION")
        report.append("-" * 40)
        if results['patterns_found']:
            for pattern in results['patterns_found']:
                severity_icon = '🔴' if pattern['severity'] == 'high' else '🟡'
                report.append(f"   {severity_icon} {pattern['message']}")
        else:
            report.append("   ✅ No common patterns detected")
        
        # Common Password Check
        report.append("\n" + "-" * 40)
        report.append("📋 LEAKED PASSWORD CHECK")
        report.append("-" * 40)
        if results['is_common']['is_common']:
            report.append(f"   🚨 {results['is_common']['message']}")
        else:
            report.append(f"   ✅ {results['is_common']['message']}")
        
        # Recommendations
        report.append("\n" + "-" * 40)
        report.append("💡 RECOMMENDATIONS")
        report.append("-" * 40)
        for rec in results['recommendations']:
            report.append(f"   {rec}")
        
        report.append("\n" + "=" * 60)
        
        return '\n'.join(report)


# Example usage and testing
if __name__ == '__main__':
    analyzer = PasswordStrengthAnalyzer()
    
    test_passwords = [
        'password123',
        'MyS3cur3P@ss!',
        'correcthorsebatterystaple',
        'qwerty',
        'Tr0ub4dor&3'
    ]
    
    for pwd in test_passwords:
        print(analyzer.get_detailed_report(pwd))
