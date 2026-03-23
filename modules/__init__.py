"""
Password Security Toolkit - Modules Package

This package contains all the core modules for password security analysis,
hashing, and attack simulation for educational purposes.

Modules:
    - strength_analyzer: Evaluate password strength and entropy
    - hashing: Various hashing algorithms implementation
    - brute_force: Brute force attack simulator
    - dictionary_attack: Dictionary-based attack simulator
    - time_estimator: Crack time estimation
    - utils: Utility functions and helpers
"""

from .strength_analyzer import PasswordStrengthAnalyzer
from .hashing import HashingModule
from .brute_force import BruteForceSimulator
from .dictionary_attack import DictionaryAttackSimulator
from .time_estimator import CrackTimeEstimator
from .utils import Logger, format_time, format_number

__all__ = [
    'PasswordStrengthAnalyzer',
    'HashingModule',
    'BruteForceSimulator',
    'DictionaryAttackSimulator',
    'CrackTimeEstimator',
    'Logger',
    'format_time',
    'format_number'
]

__version__ = '1.0.0'
__author__ = 'Password Security Toolkit'
