# Juniper Password Change Script

A Python script for automating password changes on Juniper network devices.

## Features

- **Single Device Mode**: Change passwords on individual devices with dry run or live commit
- **Bulk Mode**: Process multiple devices from a text file
- **User Validation**: Verifies target user exists before attempting password change
- **Password Verification**: Confirms new password works by testing SSH login
- **Audit Logging**: All operations logged to CSV for compliance
- **Pre-flight Checks**: Tests connectivity before bulk operations
- **Hostname Extraction**: Displays device hostnames for easy identification

## Requirements

- Python 3.6+
- netmiko

Install required library:
```bash
pip install netmiko
```

## Usage

Run the script:
```bash
python juniper_password_change.py
```

### Menu Options

1. **Test Connection** - Verify SSH connectivity to a device
2. **Dry Run** - Preview password changes without committing
3. **Live Mode** - Change password and commit to device
4. **Bulk Mode** - Process multiple devices from a file
5. **View Report** - Display summary of all operations

### Bulk Mode Setup

Create a `devices.txt` file with one IP address per line:
```
# Production Switches
10.30.0.240
10.30.0.241
10.30.0.242
```

Lines starting with `#` are treated as comments.

## How It Works

1. Connects to device via SSH using Netmiko
2. Validates that target user exists on the device
3. Enters configuration mode
4. Sends password change command (handles interactive prompts)
5. Shows configuration diff
6. Commits changes (or rolls back in dry run mode)
7. Verifies new password by attempting SSH login
8. Logs operation to CSV file

## Output Files

- `password_change_log.csv` - Audit log of all operations
- `password_change_<ip>_<user>.log` - Session logs for each device

## CSV Log Format

The audit log includes:
- Timestamp
- Device IP and Hostname
- Target User
- Admin User (who made the change)
- Operation Type
- Status (Success/Failed)
- Verification Status
- Message/Error Details

## Safety Features

- User validation before password change
- Dry run mode for testing
- Password verification after commit
- Pre-flight connectivity checks for bulk operations
- Continue-on-failure (bulk mode processes all devices even if some fail)
- Comprehensive error handling and logging

## Example Workflow

### Single Device
```
1. Run script: python juniper_password_change.py
2. Select option 3 (Live Mode)
3. Enter device IP: 10.30.0.240
4. Enter admin credentials
5. Enter target username and new password
6. Script validates, changes, commits, and verifies
```

### Bulk Operation
```
1. Create devices.txt with IP addresses
2. Run script: python juniper_password_change.py
3. Select option 4 (Bulk Mode)
4. Enter device list filename: devices.txt
5. Enter admin credentials
6. Enter target username and new password
7. Script runs pre-flight check, then processes all devices
```

## Troubleshooting

**Connection timeout**: Check network connectivity and SSH access
**User validation failed**: Target user doesn't exist on device
**Commit failed**: Check device configuration and permissions
**Verification failed**: Password changed but couldn't verify (may still be successful)

## Notes

- Requires SSH access to Juniper devices
- Admin account needs permission to modify user passwords
- NETCONF is not required
- Tested on Juniper JunOS devices

## License

MIT

