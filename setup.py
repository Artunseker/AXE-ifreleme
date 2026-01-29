from setuptools import setup, find_packages

setup(
    name="axe_security",
    version="2.0.0",
    description="A professional wrapper for Pure Python AES and Custom Hashing. Zero Dependencies.",
    author="Fevzi Yuşa Karababa",
    packages=find_packages(),
    install_requires=[
        # ZERO DEPENDENCIES!
    ],
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires='>=3.7',
)
