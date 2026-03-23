#!/usr/bin/env python3
"""
Password Security Toolkit - Main CLI Interface

A comprehensive educational toolkit for learning about password security,
hashing algorithms, and attack simulations.

EDUCATIONAL PURPOSES ONLY - Do not use for unauthorized access.

Features:
    1. Password Strength Analyzer
    2. Hashing Module (MD5, SHA-256, bcrypt)
    3. Brute Force Attack Simulator
    4. Dictionary Attack Simulator
    5. Time-to-Crack Estimator

Author: Password Security Toolkit
Version: 1.0.0
License: MIT
"""

import sys
import os

# Add parent directory to path for module imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.strength_analyzer import PasswordStrengthAnalyzer
from modules.hashing import HashingModule
from modules.brute_force import BruteForceSimulator
from modules.dictionary_attack import DictionaryAttackSimulator
from modules.time_estimator import CrackTimeEstimator
from modules.utils import (
    Logger, print_welcome, print_banner, print_section,
    clear_screen, get_secure_input, validate_hash
)


class PasswordSecurityToolkit:
    """
    Main class for the Password Security Toolkit CLI.
    
    Provides a menu-driven interface for all security tools.
    """
    
    def __init__(self):
        """Initialize all toolkit modules."""
        self.logger = Logger()
        self.strength_analyzer = PasswordStrengthAnalyzer()
        self.hasher = HashingModule()
        self.brute_force = BruteForceSimulator()
        self.dictionary_attack = DictionaryAttackSimulator()
        self.time_estimator = CrackTimeEstimator()
        
        self.running = True
    
    def display_main_menu(self) -> None:
        """Display the main menu options."""
        print("\n" + "=" * 60)
        print("                    MAIN MENU")
        print("=" * 60)
        print("""
    1. 🔍 Check Password Strength
    2. 🔐 Hash a Password
    3. 💥 Simulate Brute Force Attack
    4. 📖 Run Dictionary Attack
    5. ⏱️  Estimate Crack Time
    6. 📊 Compare Hashing Algorithms
    7. 🔄 Compare Multiple Passwords
    8. ℹ️  About & Security Tips
    0. 🚪 Exit
        """)
        print("=" * 60)
    
    def get_menu_choice(self) -> str:
        """Get user's menu choice."""
        return input("\n👉 Enter your choice (0-8): ").strip()
    
    def pause(self) -> None:
        """Pause and wait for user input."""
        input("\n[Press Enter to continue...]")
    
    def run(self) -> None:
        """Main application loop."""
        print_welcome()
        
        while self.running:
            self.display_main_menu()
            choice = self.get_menu_choice()
            
            try:
                if choice == '1':
                    self.check_password_strength()
                elif choice == '2':
                    self.hash_password()
                elif choice == '3':
                    self.run_brute_force()
                elif choice == '4':
                    self.run_dictionary_attack()
                elif choice == '5':
                    self.estimate_crack_time()
                elif choice == '6':
                    self.compare_algorithms()
                elif choice == '7':
                    self.compare_passwords()
                elif choice == '8':
                    self.show_about()
                elif choice == '0':
                    self.exit_toolkit()
                else:
                    print("\n❌ Invalid choice. Please enter a number 0-8.")
            except KeyboardInterrupt:
                print("\n\n⚠️ Operation cancelled.")
            except Exception as e:
                print(f"\n❌ An error occurred: {e}")
                self.logger.log_error(str(e))
            
            if self.running:
                self.pause()
    
    def check_password_strength(self) -> None:
        """Option 1: Check password strength."""
        print_section("PASSWORD STRENGTH ANALYZER")
        
        password = input("\n🔑 Enter password to analyze: ")
        
        if not password:
            print("❌ No password entered.")
            return
        
        print(self.strength_analyzer.get_detailed_report(password))
        
        self.logger.log_info(f"Strength check: {len(password)} chars")
    
    def hash_password(self) -> None:
        """Option 2: Hash a password."""
        print_section("PASSWORD HASHING")
        
        password = input("\n🔑 Enter password to hash: ")
        
        if not password:
            print("❌ No password entered.")
            return
        
        print("\n📋 Select hashing algorithm:")
        print("   1. MD5 (fast, INSECURE)")
        print("   2. SHA-256 (fast, NOT recommended for passwords)")
        print("   3. bcrypt (slow, SECURE)")
        print("   4. All algorithms (comparison)")
        
        algo_choice = input("\n👉 Enter choice (1-4): ").strip()
        
        if algo_choice == '1':
            print(self.hasher.get_hash_report(password, 'md5'))
        elif algo_choice == '2':
            print(self.hasher.get_hash_report(password, 'sha256'))
        elif algo_choice == '3':
            print(self.hasher.get_hash_report(password, 'bcrypt'))
        elif algo_choice == '4':
            print(self.hasher.get_hash_report(password, 'md5'))
            print(self.hasher.get_hash_report(password, 'sha256'))
            print(self.hasher.get_hash_report(password, 'bcrypt'))
        else:
            print("❌ Invalid choice.")
        
        self.logger.log_info("Password hashing performed")
    
    def run_brute_force(self) -> None:
        """Option 3: Simulate brute force attack."""
        print_section("BRUTE FORCE ATTACK SIMULATOR")
        
        print("\n⚠️  This is an EDUCATIONAL simulation only!")
        print("    We will hash a password and then attempt to crack it.\n")
        
        # Get password or hash
        print("Choose mode:")
        print("   1. Enter a password (will be hashed first)")
        print("   2. Enter an existing hash")
        
        mode = input("\n👉 Enter choice (1-2): ").strip()
        
        if mode == '1':
            password = input("🔑 Enter password to test: ")
            if not password:
                print("❌ No password entered.")
                return
            
            # Select algorithm
            print("\n📋 Select hash algorithm:")
            print("   1. MD5")
            print("   2. SHA-256")
            algo_choice = input("👉 Enter choice (1-2): ").strip()
            algorithm = 'sha256' if algo_choice == '2' else 'md5'
            
            import hashlib
            if algorithm == 'md5':
                target_hash = hashlib.md5(password.encode()).hexdigest()
            else:
                target_hash = hashlib.sha256(password.encode()).hexdigest()
            
            print(f"\n🔐 Hash generated: {target_hash}")
            
        elif mode == '2':
            target_hash = input("🔐 Enter hash to crack: ").strip()
            hash_type = validate_hash(target_hash)
            if not hash_type or hash_type == 'bcrypt':
                print("❌ Invalid hash or unsupported type (bcrypt too slow for demo).")
                return
            algorithm = hash_type
        else:
            print("❌ Invalid choice.")
            return
        
        # Get charset
        print("\n📋 Select character set:")
        print("   1. Digits only (0-9) - fastest")
        print("   2. Lowercase letters (a-z)")
        print("   3. Letters (a-z, A-Z)")
        print("   4. Alphanumeric (a-z, A-Z, 0-9)")
        print("   5. Full charset (all printable) - slowest")
        
        charset_map = {
            '1': 'digits',
            '2': 'lowercase',
            '3': 'letters',
            '4': 'alphanumeric',
            '5': 'full'
        }
        charset_choice = input("👉 Enter choice (1-5): ").strip()
        charset = charset_map.get(charset_choice, 'digits')
        
        # Get max length
        max_length = input("📏 Enter max password length to try (default 4): ").strip()
        try:
            max_length = int(max_length) if max_length else 4
            max_length = min(max_length, 8)  # Limit for demo
        except ValueError:
            max_length = 4
        
        # Calculate and show keyspace
        keyspace = self.brute_force.calculate_keyspace(
            self.brute_force.CHARSETS.get(charset, charset),
            1, max_length
        )
        print(f"\n📊 Total combinations to try: {keyspace['total_combinations']:,}")
        
        confirm = input("⚡ Start attack simulation? (y/n): ").strip().lower()
        if confirm != 'y':
            print("Attack cancelled.")
            return
        
        # Log and run attack
        self.logger.log_attack_start('brute_force', target_hash, {
            'algorithm': algorithm,
            'charset': charset,
            'max_length': max_length
        })
        
        results = self.brute_force.attack(
            target_hash=target_hash,
            algorithm=algorithm,
            charset=charset,
            max_length=max_length,
            timeout_seconds=120
        )
        
        print(self.brute_force.get_attack_report(results))
        
        self.logger.log_attack_end(
            'brute_force',
            results['success'],
            results['attempts'],
            results['time_elapsed'],
            results.get('password_found')
        )
    
    def run_dictionary_attack(self) -> None:
        """Option 4: Run dictionary attack simulation."""
        print_section("DICTIONARY ATTACK SIMULATOR")
        
        print("\n⚠️  This is an EDUCATIONAL simulation only!")
        print("    We will attempt to find the password using a wordlist.\n")
        
        # Get password or hash
        print("Choose mode:")
        print("   1. Enter a password (will be hashed first)")
        print("   2. Enter an existing hash")
        
        mode = input("\n👉 Enter choice (1-2): ").strip()
        
        if mode == '1':
            password = input("🔑 Enter password to test: ")
            if not password:
                print("❌ No password entered.")
                return
            
            print("\n📋 Select hash algorithm:")
            print("   1. MD5")
            print("   2. SHA-256")
            algo_choice = input("👉 Enter choice (1-2): ").strip()
            algorithm = 'sha256' if algo_choice == '2' else 'md5'
            
            import hashlib
            if algorithm == 'md5':
                target_hash = hashlib.md5(password.encode()).hexdigest()
            else:
                target_hash = hashlib.sha256(password.encode()).hexdigest()
            
            print(f"\n🔐 Hash generated: {target_hash}")
            
        elif mode == '2':
            target_hash = input("🔐 Enter hash to crack: ").strip()
            hash_type = validate_hash(target_hash)
            if not hash_type or hash_type == 'bcrypt':
                print("❌ Invalid hash or unsupported type.")
                return
            algorithm = hash_type
        else:
            print("❌ Invalid choice.")
            return
        
        # Variation options
        print("\n📋 Use password variations?")
        print("   This tries case changes and number suffixes (e.g., Password1)")
        use_variations = input("👉 Enable variations? (y/n, default y): ").strip().lower()
        use_variations = use_variations != 'n'
        
        confirm = input("\n⚡ Start dictionary attack? (y/n): ").strip().lower()
        if confirm != 'y':
            print("Attack cancelled.")
            return
        
        # Log and run attack
        self.logger.log_attack_start('dictionary', target_hash, {
            'algorithm': algorithm,
            'variations': use_variations
        })
        
        results = self.dictionary_attack.attack(
            target_hash=target_hash,
            algorithm=algorithm,
            use_variations=use_variations
        )
        
        print(self.dictionary_attack.get_attack_report(results))
        
        self.logger.log_attack_end(
            'dictionary',
            results.get('success', False),
            results.get('attempts', 0),
            results.get('time_elapsed', 0),
            results.get('password_found')
        )
    
    def estimate_crack_time(self) -> None:
        """Option 5: Estimate crack time."""
        print_section("TIME-TO-CRACK ESTIMATOR")
        
        print("\nChoose estimation mode:")
        print("   1. Analyze a specific password")
        print("   2. Estimate by parameters (length, charset)")
        
        mode = input("\n👉 Enter choice (1-2): ").strip()
        
        if mode == '1':
            password = input("🔑 Enter password to analyze: ")
            if not password:
                print("❌ No password entered.")
                return
            
            print("\n📋 Select hash algorithm for estimation:")
            print("   1. MD5 (fastest to crack)")
            print("   2. SHA-256")
            print("   3. bcrypt (slowest to crack)")
            
            algo_choice = input("👉 Enter choice (1-3): ").strip()
            algo_map = {'1': 'md5', '2': 'sha256', '3': 'bcrypt'}
            algorithm = algo_map.get(algo_choice, 'md5')
            
            print(self.time_estimator.get_estimate_report(password=password, hash_type=algorithm))
            
        elif mode == '2':
            print("\n📋 Select character set:")
            print("   1. Digits only (0-9)")
            print("   2. Lowercase (a-z)")
            print("   3. Mixed case (a-z, A-Z)")
            print("   4. Alphanumeric (a-z, A-Z, 0-9)")
            print("   5. Full (with symbols)")
            
            charset_map = {
                '1': 'digits',
                '2': 'lowercase',
                '3': 'letters',
                '4': 'alphanumeric',
                '5': 'full'
            }
            charset_choice = input("👉 Enter choice (1-5): ").strip()
            charset = charset_map.get(charset_choice, 'full')
            
            length = input("📏 Enter password length: ").strip()
            try:
                length = int(length)
            except ValueError:
                length = 8
            
            print("\n📋 Select hash algorithm:")
            print("   1. MD5")
            print("   2. SHA-256")
            print("   3. bcrypt")
            
            algo_choice = input("👉 Enter choice (1-3): ").strip()
            algo_map = {'1': 'md5', '2': 'sha256', '3': 'bcrypt'}
            algorithm = algo_map.get(algo_choice, 'md5')
            
            print(self.time_estimator.get_estimate_report(
                charset=charset, 
                length=length, 
                hash_type=algorithm
            ))
        else:
            print("❌ Invalid choice.")
        
        self.logger.log_info("Crack time estimation performed")
    
    def compare_algorithms(self) -> None:
        """Option 6: Compare hashing algorithms."""
        print_section("HASHING ALGORITHM COMPARISON")
        
        password = input("\n🔑 Enter test password: ")
        if not password:
            password = "TestPassword123!"
            print(f"   Using default: {password}")
        
        print(self.hasher.get_comparison_report(password))
        
        self.logger.log_info("Algorithm comparison performed")
    
    def compare_passwords(self) -> None:
        """Option 7: Compare multiple passwords."""
        print_section("COMPARE MULTIPLE PASSWORDS")
        
        print("\nEnter passwords to compare (one per line, empty line to finish):")
        passwords = []
        
        while True:
            pwd = input(f"   Password {len(passwords) + 1}: ")
            if not pwd:
                break
            passwords.append(pwd)
            if len(passwords) >= 10:
                print("   (Maximum 10 passwords)")
                break
        
        if not passwords:
            print("❌ No passwords entered.")
            return
        
        print("\n📋 Select hash algorithm:")
        print("   1. MD5")
        print("   2. SHA-256")
        print("   3. bcrypt")
        
        algo_choice = input("👉 Enter choice (1-3): ").strip()
        algo_map = {'1': 'md5', '2': 'sha256', '3': 'bcrypt'}
        algorithm = algo_map.get(algo_choice, 'md5')
        
        print(self.time_estimator.compare_passwords(passwords, algorithm))
        
        self.logger.log_info(f"Password comparison: {len(passwords)} passwords")
    
    def show_about(self) -> None:
        """Option 8: Show about information and security tips."""
        print_section("ABOUT & SECURITY TIPS")
        
        about_text = """
╔════════════════════════════════════════════════════════════════╗
║              PASSWORD SECURITY TOOLKIT v1.0                    ║
╠════════════════════════════════════════════════════════════════╣
║                                                                ║
║  An educational tool for understanding password security.      ║
║                                                                ║
║  MODULES INCLUDED:                                             ║
║  • Password Strength Analyzer - Evaluate password security     ║
║  • Hashing Module - Learn about MD5, SHA-256, bcrypt           ║
║  • Brute Force Simulator - See how attacks work                ║
║  • Dictionary Attack - Understand wordlist attacks             ║
║  • Time Estimator - Calculate theoretical crack times          ║
║                                                                ║
╠════════════════════════════════════════════════════════════════╣
║                    🔐 SECURITY TIPS 🔐                          ║
╠════════════════════════════════════════════════════════════════╣
║                                                                ║
║  1. USE LONG PASSWORDS (12+ characters minimum)                ║
║     Each additional character multiplies attack difficulty     ║
║                                                                ║
║  2. USE ALL CHARACTER TYPES                                    ║
║     Lowercase + Uppercase + Numbers + Symbols                  ║
║                                                                ║
║  3. AVOID COMMON PATTERNS                                      ║
║     No: keyboard patterns, dates, names, dictionary words      ║
║                                                                ║
║  4. USE A PASSWORD MANAGER                                     ║
║     Generate and store unique passwords for each site          ║
║                                                                ║
║  5. ENABLE TWO-FACTOR AUTHENTICATION                           ║
║     Adds an extra layer even if password is compromised        ║
║                                                                ║
║  6. NEVER REUSE PASSWORDS                                      ║
║     One breach shouldn't compromise all your accounts          ║
║                                                                ║
║  7. CONSIDER PASSPHRASES                                       ║
║     "correct-horse-battery-staple" > "Tr0ub4dor&3"             ║
║                                                                ║
╠════════════════════════════════════════════════════════════════╣
║                                                                ║
║  ⚠️  ETHICAL NOTICE: Only test passwords you own!               ║
║                                                                ║
╚════════════════════════════════════════════════════════════════╝
        """
        print(about_text)
    
    def exit_toolkit(self) -> None:
        """Exit the toolkit."""
        print("\n" + "=" * 60)
        print("   Thank you for using Password Security Toolkit!")
        print("   Remember: Use strong, unique passwords everywhere!")
        print("=" * 60)
        print("\n👋 Goodbye!\n")
        self.running = False


def main():
    """Main entry point."""
    try:
        toolkit = PasswordSecurityToolkit()
        toolkit.run()
    except KeyboardInterrupt:
        print("\n\n👋 Goodbye!")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Fatal error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
