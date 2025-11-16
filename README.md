# Overview

A cli tool that takes data at rest and encrypts it. Decryption keys are also generated. The 
encrypted file is ready to be pushed into a s3 bucket or a cloud storage. This is a good starting point in securing data pipelines and allowing data owners to securely encrypt their data before sending it to a third party.

## Pre Encryption

In the future I will remove the keys being generated on disk. User will be prompted to enter keys.
Also I think it is good practice to generate a report of the data before encryption. This might include the following:

- data shape
- data hash `data fingerprint`
- data timestamp

This creates a solid chain of custody that you might need to incorporate with standard workflows.


## Commands

```bash

# 1. Encrypt a single file
go run main.go encrypt -in data.csv

# → data.csv.enc + key.txt

# 2. Encrypt a whole directory
go run main.go encrypt -in test_data

# → my_folder.enc + key.txt

# 3. Decrypt a file
go run main.go decrypt -in data.csv.enc -key key.txt

# → decrypted_data.csv

# 4. Decrypt a directory
go run main.go decrypt -in test_data.enc -key key.txt

# → decryptedmy_folder/   (full tree restored)
```



## File structure

```bash

.
├── data.csv #fake data
├── data.csv.enc # encrypted data
├── key.txt # keys to decrypt data
├── main.go # main application
└── README.md 

```

## Fake Data

I generated a fake dataset using Python faker package.

