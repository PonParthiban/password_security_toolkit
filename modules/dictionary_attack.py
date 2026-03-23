"""
Dictionary Attack Simulator

This module simulates dictionary-based password attacks for EDUCATIONAL PURPOSES ONLY.

Security Concepts:

    Dictionary Attack:
        - Uses a list of common passwords, words, and variations
        - Much faster than brute force for common passwords
        - Effectiveness depends on wordlist quality
    
    Why Dictionary Attacks Work:
        - Humans choose predictable passwords
        - Common patterns: names, dates, keyboard patterns
        - "Password1!" feels secure but is in many wordlists
    
    Attack Variations:
        1. Basic: Try each word as-is
        2. Case variations: password, Password, PASSWORD
        3. Common substitutions: p@ssw0rd, pa$$word
        4. Appended numbers: password1, password123
        5. Hybrid: Combine dictionary + brute force
    
    Wordlists:
        - RockYou breach: 14 million passwords
        - SecLists: Curated security wordlists
        - Custom: Targeted lists for specific targets
    
    Defense:
        - Never use dictionary words
        - Use random passphrases
        - Add entropy through length and variety

EDUCATIONAL DISCLAIMER:
    This simulator is for learning purposes only.
    Only use on systems and data you own or have permission to test.
"""

import hashlib
import time
import os
from typing import List, Optional, Dict, Callable, Generator
from pathlib import Path
from datetime import timedelta

try:
    from tqdm import tqdm
    TQDM_AVAILABLE = True
except ImportError:
    TQDM_AVAILABLE = False


class DictionaryAttackSimulator:
    """
    Educational dictionary attack simulator.
    
    Demonstrates how dictionary attacks work by trying passwords
    from a wordlist against a target hash.
    """
    
    # Common number suffixes to try
    NUMBER_SUFFIXES = ['', '1', '12', '123', '1234', '!', '1!', '123!', '@', '#']
    
    # Common leet substitutions
    LEET_MAP = {
        'a': ['a', '@', '4'],
        'e': ['e', '3'],
        'i': ['i', '1', '!'],
        'o': ['o', '0'],
        's': ['s', '$', '5'],
        't': ['t', '7'],
        'b': ['b', '8'],
        'g': ['g', '9']
    }
    
    def __init__(self, wordlist_path: str = None):
        """
        Initialize the dictionary attack simulator.
        
        Args:
            wordlist_path: Path to wordlist file (one word per line)
        """
        self.wordlist_path = wordlist_path
        self.wordlist = []
        self.attempts = 0
        self.start_time = None
        self.end_time = None
        
        # Set default wordlist path
        if wordlist_path is None:
            module_dir = Path(__file__).parent.parent
            self.wordlist_path = module_dir / 'data' / 'wordlist.txt'
    
    def load_wordlist(self, path: str = None) -> int:
        """
        Load wordlist from file.
        
        Args:
            path: Path to wordlist file
            
        Returns:
            Number of words loaded
        """
        path = path or self.wordlist_path
        self.wordlist = []
        
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    word = line.strip()
                    if word and not word.startswith('#'):
                        self.wordlist.append(word)
            
            print(f"[INFO] Loaded {len(self.wordlist)} words from {path}")
            return len(self.wordlist)
            
        except FileNotFoundError:
            print(f"[ERROR] Wordlist not found: {path}")
            return 0
        except Exception as e:
            print(f"[ERROR] Failed to load wordlist: {e}")
            return 0
    
    def _hash_password(self, password: str, algorithm: str) -> str:
        """Hash a password using specified algorithm."""
        if algorithm == 'md5':
            return hashlib.md5(password.encode()).hexdigest()
        elif algorithm == 'sha256':
            return hashlib.sha256(password.encode()).hexdigest()
        else:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
    
    def _generate_variations(self, word: str, use_case: bool = True,
                            use_leet: bool = False, 
                            use_numbers: bool = True) -> Generator[str, None, None]:
        """
        Generate password variations from a base word.
        
        Args:
            word: Base word
            use_case: Generate case variations
            use_leet: Generate leet speak variations
            use_numbers: Append common numbers
            
        Yields:
            Password variations
        """
        # Original word
        yield word
        
        if use_case:
            # lowercase
            yield word.lower()
            # UPPERCASE
            yield word.upper()
            # Capitalized
            yield word.capitalize()
            # cAPITALIZED INVERSE
            if len(word) > 1:
                yield word[0].lower() + word[1:].upper()
        
        if use_numbers:
            base_words = [word, word.lower(), word.capitalize()]
            for base in base_words:
                for suffix in self.NUMBER_SUFFIXES:
                    if suffix:  # Skip empty (already yielded base)
                        yield base + suffix
        
        # Leet speak is expensive, only do basic version
        if use_leet:
            leet_word = word.lower()
            for char, replacements in self.LEET_MAP.items():
                if char in leet_word:
                    leet_word = leet_word.replace(char, replacements[1], 1)
            if leet_word != word.lower():
                yield leet_word
    
    def attack(self, target_hash: str, algorithm: str = 'md5',
               use_variations: bool = True, use_case: bool = True,
               use_leet: bool = False, use_numbers: bool = True,
               show_progress: bool = True,
               progress_callback: Callable = None) -> Dict:
        """
        Execute dictionary attack on a hash.
        
        Args:
            target_hash: The hash to crack
            algorithm: Hash algorithm ('md5' or 'sha256')
            use_variations: Generate password variations
            use_case: Use case variations
            use_leet: Use leet speak variations
            use_numbers: Append numbers
            show_progress: Show progress bar
            progress_callback: Callback for progress updates
            
        Returns:
            Dictionary with attack results
        """
        # Load wordlist if not already loaded
        if not self.wordlist:
            self.load_wordlist()
        
        if not self.wordlist:
            return {
                'success': False,
                'error': 'No wordlist loaded',
                'attempts': 0
            }
        
        # Reset state
        self.attempts = 0
        self.start_time = time.time()
        self.end_time = None
        found = False
        found_password = None
        
        target_hash_lower = target_hash.lower()
        
        print(f"\n📖 DICTIONARY ATTACK SIMULATION")
        print(f"{'=' * 50}")
        print(f"Target hash: {target_hash[:32]}...")
        print(f"Algorithm: {algorithm.upper()}")
        print(f"Wordlist size: {len(self.wordlist)} words")
        print(f"Using variations: {use_variations}")
        if use_variations:
            print(f"  - Case variations: {use_case}")
            print(f"  - Leet substitutions: {use_leet}")
            print(f"  - Number suffixes: {use_numbers}")
        print(f"{'=' * 50}")
        print("\n⏳ Starting attack...")
        
        # Setup progress bar
        words_iter = self.wordlist
        if show_progress and TQDM_AVAILABLE:
            words_iter = tqdm(self.wordlist, desc="Dictionary", unit=" word")
        
        try:
            for word in words_iter:
                if use_variations:
                    variations = self._generate_variations(
                        word, use_case, use_leet, use_numbers
                    )
                else:
                    variations = [word]
                
                for candidate in variations:
                    self.attempts += 1
                    
                    # Hash and compare
                    candidate_hash = self._hash_password(candidate, algorithm)
                    
                    if candidate_hash == target_hash_lower:
                        found = True
                        found_password = candidate
                        break
                    
                    # Progress callback
                    if progress_callback and self.attempts % 1000 == 0:
                        progress_callback(self.attempts, candidate)
                
                if found:
                    break
                    
        except KeyboardInterrupt:
            print("\n⚠️ Attack interrupted by user")
        
        self.end_time = time.time()
        elapsed = self.end_time - self.start_time
        rate = self.attempts / elapsed if elapsed > 0 else 0
        
        results = {
            'success': found,
            'password_found': found_password,
            'attempts': self.attempts,
            'wordlist_size': len(self.wordlist),
            'time_elapsed': elapsed,
            'time_formatted': str(timedelta(seconds=int(elapsed))),
            'rate': rate,
            'rate_formatted': f'{rate:,.0f} attempts/sec',
            'algorithm': algorithm,
            'variations_used': use_variations
        }
        
        return results
    
    def get_attack_report(self, results: Dict) -> str:
        """Generate formatted attack report."""
        report = []
        report.append("\n" + "=" * 55)
        report.append("        DICTIONARY ATTACK RESULTS")
        report.append("=" * 55)
        
        if results.get('error'):
            report.append(f"\n❌ Error: {results['error']}")
        elif results['success']:
            report.append(f"\n🎉 SUCCESS! Password found in dictionary!")
            report.append(f"   Password: {results['password_found']}")
        else:
            report.append(f"\n❌ Password NOT found in dictionary")
        
        report.append(f"\n📊 ATTACK STATISTICS:")
        report.append(f"   Total attempts: {results['attempts']:,}")
        report.append(f"   Wordlist size: {results.get('wordlist_size', 'N/A')}")
        report.append(f"   Time elapsed: {results.get('time_formatted', 'N/A')}")
        report.append(f"   Attack speed: {results.get('rate_formatted', 'N/A')}")
        
        report.append(f"\n⚙️ ATTACK PARAMETERS:")
        report.append(f"   Algorithm: {results.get('algorithm', 'N/A').upper()}")
        report.append(f"   Variations: {'Enabled' if results.get('variations_used') else 'Disabled'}")
        
        if results['success']:
            report.append(f"\n💡 SECURITY INSIGHT:")
            report.append(f"   This password was found in a common wordlist!")
            report.append(f"   Use random passphrases or password generators instead.")
        else:
            report.append(f"\n💡 NOTE:")
            report.append(f"   Password not in this wordlist, but may be in larger lists.")
            report.append(f"   Real attackers use wordlists with millions of entries.")
        
        report.append("\n" + "=" * 55)
        
        return '\n'.join(report)
    
    def demo_attack(self, password: str, algorithm: str = 'md5',
                   use_variations: bool = True) -> Dict:
        """
        Demo attack - hash a password and attempt to crack it.
        
        Args:
            password: Password to test
            algorithm: Hash algorithm
            use_variations: Use password variations
            
        Returns:
            Attack results
        """
        # Hash the password
        target_hash = self._hash_password(password, algorithm)
        
        print(f"\n🔐 Demo: Testing password '{password}' with {algorithm.upper()}")
        print(f"   Hash: {target_hash}")
        
        # Run attack
        results = self.attack(
            target_hash=target_hash,
            algorithm=algorithm,
            use_variations=use_variations
        )
        
        return results
    
    def analyze_wordlist(self) -> Dict:
        """
        Analyze the loaded wordlist.
        
        Returns:
            Statistics about the wordlist
        """
        if not self.wordlist:
            self.load_wordlist()
        
        if not self.wordlist:
            return {'error': 'No wordlist loaded'}
        
        lengths = [len(w) for w in self.wordlist]
        
        return {
            'total_words': len(self.wordlist),
            'unique_words': len(set(self.wordlist)),
            'shortest': min(lengths),
            'longest': max(lengths),
            'average_length': sum(lengths) / len(lengths),
            'sample': self.wordlist[:10]
        }


# Example usage
if __name__ == '__main__':
    simulator = DictionaryAttackSimulator()
    
    print("\n" + "=" * 60)
    print("    DICTIONARY ATTACK SIMULATOR DEMO")
    print("=" * 60)
    
    # Analyze wordlist
    analysis = simulator.analyze_wordlist()
    print(f"\nWordlist analysis:")
    print(f"  Total words: {analysis.get('total_words', 'N/A')}")
    print(f"  Sample: {analysis.get('sample', [])[:5]}")
    
    # Demo attack on a common password
    results = simulator.demo_attack(
        password='password123',
        algorithm='md5',
        use_variations=True
    )
    
    print(simulator.get_attack_report(results))
