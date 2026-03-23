# Password Security Toolkit

A comprehensive educational toolkit for learning about password security, hashing algorithms, and attack simulations.

## ⚠️ Educational Disclaimer

**This toolkit is designed for EDUCATIONAL PURPOSES ONLY.**

- Learn about password security concepts
- Understand hashing algorithms
- See how attack simulations work

**DO NOT** use this tool for:
- Unauthorized access to any system
- Cracking passwords you don't own
- Any illegal or unethical activities

## 📦 Features

### 1. Password Strength Analyzer
- Evaluate password strength based on length, character variety, and entropy
- Detect common patterns (keyboard patterns, sequences, repetition)
- Check against a database of common leaked passwords
- Provide actionable recommendations

### 2. Hashing Module
- **MD5**: Fast, 128-bit hash (INSECURE - for demonstration only)
- **SHA-256**: Fast, 256-bit hash (NOT recommended for passwords)
- **bcrypt**: Slow, secure password hash (RECOMMENDED)
- Compare algorithm performance

### 3. Brute Force Simulator
- Simulate brute-force attacks on hashed passwords
- Configure character sets and max length
- Track attempts and time taken
- Educational demonstration of attack mechanics

### 4. Dictionary Attack Simulator
- Use wordlist-based attacks
- Support for password variations (case, numbers, leet speak)
- Show progress and statistics

### 5. Time-to-Crack Estimator
- Estimate crack times based on password characteristics
- Support multiple hardware configurations (CPU to nation-state)
- Compare passwords side-by-side

## 🚀 Installation

### Requirements
- Python 3.7 or higher
- Optional: `bcrypt` for secure password hashing
- Optional: `tqdm` for progress bars

### Setup

1. Clone or download the toolkit:
```bash
cd ~/password_security_toolkit
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

Or install individually:
```bash
pip install bcrypt tqdm
```

3. Run the toolkit:
```bash
python main.py
```

## 📁 Project Structure

```
password_security_toolkit/
├── main.py                    # Main CLI interface
├── requirements.txt           # Python dependencies
├── README.md                  # This file
├── modules/
│   ├── __init__.py           # Module exports
│   ├── strength_analyzer.py  # Password strength analysis
│   ├── hashing.py            # Hashing algorithms
│   ├── brute_force.py        # Brute force simulator
│   ├── dictionary_attack.py  # Dictionary attack simulator
│   ├── time_estimator.py     # Crack time estimation
│   └── utils.py              # Utility functions
├── data/
│   ├── common_passwords.txt  # Common leaked passwords
│   └── wordlist.txt          # Dictionary for attacks
└── logs/
    └── attack_log_*.log      # Attack simulation logs
```

## 🎮 Usage

### Interactive CLI

Run the main interface:
```bash
python main.py
```

Navigate the menu-driven interface to access all features.

### Individual Modules

You can also use modules directly in Python:

```python
# Password Strength Analysis
from modules.strength_analyzer import PasswordStrengthAnalyzer

analyzer = PasswordStrengthAnalyzer()
print(analyzer.get_detailed_report("MyPassword123!"))

# Hashing
from modules.hashing import HashingModule

hasher = HashingModule()
print(hasher.hash_password("MyPassword", "bcrypt"))

# Time Estimation
from modules.time_estimator import CrackTimeEstimator

estimator = CrackTimeEstimator()
print(estimator.get_estimate_report(password="MySecureP@ss!"))
```

## 📊 Sample Output

### Password Strength Analysis
```
============================================================
        PASSWORD STRENGTH ANALYSIS REPORT
============================================================

📝 Password: M****! (12 characters)
🏆 Strength: STRONG 💪 (85/100)

----------------------------------------
📊 ENTROPY ANALYSIS
----------------------------------------
   Bits of entropy: 71.45
   Calculation: 12 × log₂(94) = 71.45 bits
   Assessment: Strong - Would take years to crack

----------------------------------------
🔤 CHARACTER COMPOSITION
----------------------------------------
   Lowercase (a-z): ✅ (6 chars)
   Uppercase (A-Z): ✅ (2 chars)
   Digits (0-9):    ✅ (3 chars)
   Symbols (!@#):   ✅ (1 chars)
   Character pool:  94 possible characters
```

### Time Estimation
```
=================================================================
        TIME-TO-CRACK ESTIMATION REPORT
=================================================================

📊 PASSWORD CHARACTERISTICS:
   Length: 12 characters
   Character set: Full charset (with symbols)
   Charset size: 94 possible characters
   Total combinations: 475.92 quadrillion
   Entropy: 78.66 bits

⏱️  CRACK TIME ESTIMATES:

   Hardware                            Average              Maximum
   ---------------------------------------------------------------------------
   CPU (Single Core)                   ~75.39 years         ~150.78 years
   GPU (Single, High-End)              ~188.48 milliseconds ~376.96 milliseconds
   Nation-State Resources              ~7.53 hours          ~15.07 hours

💡 SECURITY ASSESSMENT:
   ✅ STRONG - Very secure
   Recommendation: Excellent password strength
```

## 🔐 Security Concepts Explained

### Entropy
Entropy measures password unpredictability. Formula: `E = L × log₂(R)`
- L = password length
- R = character set size (pool)
- Higher entropy = harder to crack

### Hashing vs Encryption
- **Hashing**: One-way function (cannot reverse)
- **Encryption**: Two-way (can decrypt with key)
- Passwords should be HASHED, not encrypted

### Why bcrypt?
1. Built-in salt prevents rainbow table attacks
2. Adjustable work factor makes it intentionally slow
3. Designed specifically for password storage
4. Battle-tested for decades

### Attack Types
- **Brute Force**: Try every possible combination
- **Dictionary**: Use lists of common passwords
- **Rainbow Table**: Precomputed hash lookups (defeated by salting)
- **Hybrid**: Combine dictionary with variations

## 📝 Security Tips

1. **Use long passwords** (12+ characters minimum)
2. **Use all character types** (lowercase, uppercase, digits, symbols)
3. **Avoid common patterns** (keyboard sequences, dates, names)
4. **Use a password manager** (generate and store unique passwords)
5. **Enable two-factor authentication** where available
6. **Never reuse passwords** across sites
7. **Consider passphrases** (multiple random words)

## 🤝 Contributing

This is an educational project. Contributions to improve educational content, fix bugs, or add features are welcome.

## 📄 License

MIT License - Free for educational use.

## 🙏 Acknowledgments

- Educational concepts based on OWASP guidelines
- Common passwords list sourced from public breach compilations
- Inspired by various cybersecurity educational resources

---

**Remember: Use strong, unique passwords for every account!**
