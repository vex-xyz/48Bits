from setuptools import setup, find_packages

setup(
    name="48Bits",
    version="1.0.0",
    description="48Bits — temporary encrypted message system (Universal & Private modes)",
    packages=find_packages(),
    install_requires=[
        "cryptography>=41.0.0",
        "argon2-cffi>=23.1.0",
    ],
    entry_points={
        "console_scripts": [
            "48bits=bits48.cli:main",
        ],
    },
    python_requires=">=3.8",
)
