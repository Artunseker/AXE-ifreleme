from setuptools import setup, find_packages
import os

long_description = """
# AXE Security

A professional, **zero-dependency** Python encryption library.

Includes:
- `SecretCipher`: Pure Python AES-256-CTR + HMAC-SHA256
- `PasswordHasher`: PBKDF2-HMAC-SHA256
"""

setup(
    name="axe_security",
    version="1.0.0",
    description="A professional wrapper for Pure Python AES and Custom Hashing. Zero Dependencies.",
    author="Artun Şeker",
    packages=find_packages(),
    install_requires=[],  # Core library: ZERO DEPENDENCIES!
    extras_require={
        "full": ["cryptography>=41.0"],  # Optional: for aes_manager.py (AES-GCM demo)
    },
    long_description=long_description,
    long_description_content_type="text/markdown",
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires='>=3.7',
)
