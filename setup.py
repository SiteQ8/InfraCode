from pathlib import Path

from setuptools import find_packages, setup

setup(
    name="infracode",
    version="1.0.0",
    author="Ali AlEnezi",
    author_email="Site@hotmail.com",
    description="Checks, plans and scans a description of infrastructure, without creating anything in a cloud",
    long_description=Path(__file__).with_name("README.md").read_text(encoding="utf-8"),
    long_description_content_type="text/markdown",
    url="https://github.com/SiteQ8/InfraCode",
    packages=find_packages(exclude=["tests"]),
    python_requires=">=3.10",
    install_requires=["pyyaml>=6.0", "cryptography>=41.0"],
    extras_require={
        "api": ["fastapi>=0.104", "uvicorn>=0.24"],
        "dev": ["fastapi>=0.104", "uvicorn>=0.24", "httpx>=0.25", "pytest>=7.4", "ruff>=0.1"],
    },
    entry_points={"console_scripts": ["infracode=cli.main:main"]},
    classifiers=[
        "Intended Audience :: Developers",
        "Intended Audience :: Education",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Topic :: Security",
        "Topic :: System :: Systems Administration",
    ],
)
