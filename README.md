# Secure-IM-application
Secure IM application that utilizes moving target defense.

Language: python 3.14.4

Required dependencies: 

Commands for client and server:
    - start server: python3 server.py 
    - start a client: python3 client.py
        - clients must be started in seperate terminals

Trigger migration: 
    - Simplest way is to run "python3 attacker.py flood --port [client chat port number]" command
