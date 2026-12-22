# 🔍 Port Scanner (GUI-Based)

A multithreaded Python port scanner with a graphical user interface.

## 🚀 Features

* Scan custom port ranges
* Multithreaded scanning (fast performance)
* GUI-based interface (easy to use)
* Displays open ports with service names
* Save scan results to file

## ▶️ How It Works

The scanner attempts to establish a connection with each port on the target system.
If the connection is successful, the port is marked as open.

## 💻 Usage

Enter the Target – an IP address (e.g. 192.168.1.1) or hostname (e.g. scanme.nmap.org).
Set the Start Port and End Port (defaults: 1 – 1024).
Click Start Scan. Open ports appear in real time in the results pane.
Click Stop to cancel a scan early.
After a scan completes, click Save Results to write the open-port list to a text file.

## ⚠️ Disclaimer

This tool is intended for educational purposes only.
Do not scan systems without proper authorization.
