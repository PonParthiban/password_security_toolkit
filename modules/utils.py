"""
Utility Functions for Password Security Toolkit

This module provides shared utilities including:
- Logging functionality
- Time formatting
- Number formatting
- Progress display
- Common helper functions
"""

import os
import time
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional


class Logger:
    """
    Attack logging utility for recording simulation attempts.
    
    Logs are stored in the logs/ directory and include:
    - Timestamp
    - Attack type
    - Target hash
    - Result (success/failure)
    - Statistics
    """
    
    def __init__(self, log_dir: str = None, log_name: str = 'attack_log'):
        """
        Initialize the logger.
        
        Args:
            log_dir: Directory for log files
            log_name: Base name for log files
        """
        if log_dir is None:
            module_dir = Path(__file__).parent.parent
            log_dir = module_dir / 'logs'
        
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        
        # Create dated log file
        date_str = datetime.now().strftime('%Y%m%d')
        log_file = self.log_dir / f'{log_name}_{date_str}.log'
        
        # Configure logging
        self.logger = logging.getLogger('PasswordToolkit')
        self.logger.setLevel(logging.INFO)
        
        # Avoid duplicate handlers
        if not self.logger.handlers:
            # File handler
            file_handler = logging.FileHandler(log_file)
            file_handler.setLevel(logging.INFO)
            file_format = logging.Formatter(
                '%(asctime)s | %(levelname)s | %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            file_handler.setFormatter(file_format)
            self.logger.addHandler(file_handler)
            
            # Console handler (optional, less verbose)
            console_handler = logging.StreamHandler()
            console_handler.setLevel(logging.WARNING)
            console_format = logging.Formatter('%(levelname)s: %(message)s')
            console_handler.setFormatter(console_format)
            self.logger.addHandler(console_handler)
    
    def log_attack_start(self, attack_type: str, target_hash: str, 
                        parameters: dict = None) -> None:
        """Log the start of an attack simulation."""
        self.logger.info(f"ATTACK START | Type: {attack_type} | Target: {target_hash[:16]}...")
        if parameters:
            self.logger.info(f"PARAMETERS | {parameters}")
    
    def log_attack_end(self, attack_type: str, success: bool, 
                      attempts: int, time_elapsed: float,
                      password_found: str = None) -> None:
        """Log the end of an attack simulation."""
        status = "SUCCESS" if success else "FAILED"
        self.logger.info(
            f"ATTACK END | Type: {attack_type} | Status: {status} | "
            f"Attempts: {attempts:,} | Time: {time_elapsed:.2f}s"
        )
        if password_found:
            self.logger.info(f"PASSWORD FOUND | {password_found}")
    
    def log_info(self, message: str) -> None:
        """Log an info message."""
        self.logger.info(message)
    
    def log_warning(self, message: str) -> None:
        """Log a warning message."""
        self.logger.warning(message)
    
    def log_error(self, message: str) -> None:
        """Log an error message."""
        self.logger.error(message)


def format_time(seconds: float) -> str:
    """
    Format seconds into human-readable time string.
    
    Args:
        seconds: Time in seconds
        
    Returns:
        Formatted time string
    """
    if seconds < 0:
        return "Invalid"
    
    if seconds < 1e-6:
        return "< 1 µs"
    elif seconds < 1e-3:
        return f"{seconds * 1e6:.2f} µs"
    elif seconds < 1:
        return f"{seconds * 1e3:.2f} ms"
    elif seconds < 60:
        return f"{seconds:.2f} seconds"
    elif seconds < 3600:
        minutes = seconds / 60
        return f"{minutes:.1f} minutes"
    elif seconds < 86400:
        hours = seconds / 3600
        return f"{hours:.1f} hours"
    elif seconds < 31536000:
        days = seconds / 86400
        return f"{days:.1f} days"
    else:
        years = seconds / 31536000
        if years > 1e9:
            return f"{years:.2e} years"
        else:
            return f"{years:,.0f} years"


def format_number(num: float) -> str:
    """
    Format large numbers with appropriate units.
    
    Args:
        num: Number to format
        
    Returns:
        Formatted number string
    """
    if num >= 1e18:
        return f"{num / 1e18:.2f} quintillion"
    elif num >= 1e15:
        return f"{num / 1e15:.2f} quadrillion"
    elif num >= 1e12:
        return f"{num / 1e12:.2f} trillion"
    elif num >= 1e9:
        return f"{num / 1e9:.2f} billion"
    elif num >= 1e6:
        return f"{num / 1e6:.2f} million"
    elif num >= 1000:
        return f"{num:,.0f}"
    else:
        return f"{num:.2f}"


class ProgressBar:
    """
    Simple text-based progress bar for when tqdm is not available.
    """
    
    def __init__(self, total: int, width: int = 50, desc: str = "Progress"):
        """
        Initialize progress bar.
        
        Args:
            total: Total number of items
            width: Width of the progress bar in characters
            desc: Description text
        """
        self.total = total
        self.width = width
        self.desc = desc
        self.current = 0
        self.start_time = time.time()
    
    def update(self, n: int = 1) -> None:
        """Update progress by n items."""
        self.current += n
        self._display()
    
    def _display(self) -> None:
        """Display the progress bar."""
        if self.total == 0:
            percent = 100
        else:
            percent = (self.current / self.total) * 100
        
        filled = int(self.width * self.current // self.total)
        bar = '█' * filled + '░' * (self.width - filled)
        
        elapsed = time.time() - self.start_time
        rate = self.current / elapsed if elapsed > 0 else 0
        
        print(f'\r{self.desc}: |{bar}| {percent:.1f}% ({self.current:,}/{self.total:,}) [{rate:,.0f}/s]', 
              end='', flush=True)
    
    def finish(self) -> None:
        """Complete the progress bar."""
        self.current = self.total
        self._display()
        print()  # Newline


def clear_screen() -> None:
    """Clear the terminal screen."""
    os.system('cls' if os.name == 'nt' else 'clear')


def print_banner(text: str, width: int = 60, char: str = '=') -> None:
    """
    Print a text banner with decorative borders.
    
    Args:
        text: Banner text
        width: Total width of banner
        char: Border character
    """
    print(char * width)
    print(text.center(width))
    print(char * width)


def print_section(title: str, width: int = 50, char: str = '-') -> None:
    """Print a section header."""
    print(f"\n{char * width}")
    print(f" {title}")
    print(char * width)


def get_secure_input(prompt: str = "Enter password: ") -> str:
    """
    Get password input without echoing to screen (when possible).
    
    Args:
        prompt: Input prompt text
        
    Returns:
        User input string
    """
    try:
        import getpass
        return getpass.getpass(prompt)
    except Exception:
        # Fallback to regular input if getpass fails
        return input(prompt)


def validate_hash(hash_string: str) -> Optional[str]:
    """
    Validate and identify hash type based on format.
    
    Args:
        hash_string: Hash string to validate
        
    Returns:
        Hash type ('md5', 'sha256', 'bcrypt') or None if invalid
    """
    hash_string = hash_string.strip()
    
    # MD5: 32 hex characters
    if len(hash_string) == 32:
        try:
            int(hash_string, 16)
            return 'md5'
        except ValueError:
            pass
    
    # SHA-256: 64 hex characters
    elif len(hash_string) == 64:
        try:
            int(hash_string, 16)
            return 'sha256'
        except ValueError:
            pass
    
    # bcrypt: starts with $2, length ~60
    elif hash_string.startswith('$2') and len(hash_string) >= 59:
        return 'bcrypt'
    
    return None


# ASCII Art for the toolkit
TOOLKIT_BANNER = r"""
╔═══════════════════════════════════════════════════════════════════╗
║                                                                   ║
║     ██████╗  █████╗ ███████╗███████╗    ███████╗███████╗ ██████╗  ║
║     ██╔══██╗██╔══██╗██╔════╝██╔════╝    ██╔════╝██╔════╝██╔════╝  ║
║     ██████╔╝███████║███████╗███████╗    ███████╗█████╗  ██║       ║
║     ██╔═══╝ ██╔══██║╚════██║╚════██║    ╚════██║██╔══╝  ██║       ║
║     ██║     ██║  ██║███████║███████║    ███████║███████╗╚██████╗  ║
║     ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝    ╚══════╝╚══════╝ ╚═════╝  ║
║                                                                   ║
║               PASSWORD SECURITY TOOLKIT v1.0                      ║
║            Educational Cybersecurity Tool Suite                   ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
"""

DISCLAIMER = """
┌─────────────────────────────────────────────────────────────────┐
│                    ⚠️  EDUCATIONAL DISCLAIMER  ⚠️                  │
├─────────────────────────────────────────────────────────────────┤
│  This toolkit is designed for EDUCATIONAL PURPOSES ONLY.        │
│                                                                 │
│  • Learn about password security concepts                       │
│  • Understand hashing algorithms                                │
│  • See how attack simulations work                              │
│                                                                 │
│  DO NOT use this tool for:                                      │
│  • Unauthorized access to any system                            │
│  • Cracking passwords you don't own                             │
│  • Any illegal or unethical activities                          │
│                                                                 │
│  Always use strong, unique passwords and a password manager!    │
└─────────────────────────────────────────────────────────────────┘
"""


def print_welcome() -> None:
    """Print the welcome banner and disclaimer."""
    print(TOOLKIT_BANNER)
    print(DISCLAIMER)


# Example usage
if __name__ == '__main__':
    print_welcome()
    
    # Test utilities
    print("\nTesting format_time:")
    test_times = [0.000001, 0.005, 1.5, 75, 3700, 90000, 31536000 * 100]
    for t in test_times:
        print(f"  {t} seconds = {format_time(t)}")
    
    print("\nTesting format_number:")
    test_nums = [100, 1500, 1000000, 5000000000, 1.5e15]
    for n in test_nums:
        print(f"  {n} = {format_number(n)}")
    
    print("\nTesting hash validation:")
    test_hashes = [
        "5f4dcc3b5aa765d61d8327deb882cf99",  # MD5
        "5e884898da28047d9171a0d91fb2fd13e8d7e7e5b8a9d4f6c8d2e1a0b9c8d7e6",  # SHA-256 (example)
        "$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/X4GcKzXh5S5s5S5s5",  # bcrypt
        "invalid_hash"
    ]
    for h in test_hashes:
        result = validate_hash(h)
        print(f"  {h[:20]}... -> {result}")
