# Dynamic Searchable Symmetric Encryption Prototype

This repository contains the implementation used in the capstone project report.
It demonstrates a dynamic searchable symmetric encryption index with insertion,
keyword search, document-level deletion, and reusable index cells.

## Features

- HMAC-derived keyword and file tokens
- AES-256-GCM encryption for protected values
- Search array for keyword lists
- Deletion array for document-level deletion
- Free-list reuse after deletion
- Minimal command-line demo

## Dependencies

- C++17 or newer
- OpenSSL
- CMake

## Build

```bash
mkdir build
cd build
cmake ..
make