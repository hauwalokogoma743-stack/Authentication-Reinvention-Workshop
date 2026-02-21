## Overview

This PR implements two core smart contracts for the Authentication-Reinvention-Workshop project that demonstrate authentication security evolution and secret management practices on the Stacks blockchain.

## What's Changed

### New Smart Contracts

#### 1. Password Hashing Evolution Stages Contract
**File**: `contracts/password-hashing-evolution-stages.clar`  
**Lines of Code**: 365

A comprehensive contract that tracks the evolution of password security practices from plaintext to bcrypt hashing.

**Key Features**:
- User registration with initial plaintext storage (stage 0)
- Progressive migration system through 4 hashing stages:
  - Stage 0: Plaintext
  - Stage 1: MD5
  - Stage 2: Salted MD5
  - Stage 3: bcrypt (secure)
- Authentication attempt tracking with account locking after 5 failed attempts
- Breach incident recording and user exposure tracking
- Migration history audit trail
- Password update functionality respecting current hashing stage
- Comprehensive read-only functions for querying user data and statistics

**Public Functions**:
- `register-user`: Register new user with username and password
- `migrate-user-stage`: Upgrade user's password hashing to higher security stage
- `authenticate`: Simplified user authentication
- `record-breach`: Record security breach incidents
- `mark-user-breach-exposure`: Flag users affected by breaches
- `update-password`: Update user password using current hashing stage

**Read-Only Functions**:
- `get-user-info`: Retrieve complete user information
- `get-hashing-stage`: Get user's current hashing stage
- `get-migration-history`: View migration audit trail
- `get-authentication-stats`: Check login statistics
- `get-total-users`: Total registered users
- `get-total-migrations`: Total security migrations performed
- `get-breach-info`: Breach incident details
- `is-user-exposed`: Check if user was affected by breach
- `get-stage-name`: Get human-readable stage name

#### 2. JWT Secret Oops Moment Detector Contract
**File**: `contracts/jwt-secret-oops-moment-detector.clar`  
**Lines of Code**: 438

A sophisticated contract for detecting and managing exposed secrets in codebases, with emphasis on JWT secrets and production deployments.

**Key Features**:
- Secret exposure detection and recording
- Time-to-discovery metrics tracking
- Four-level severity system (Low, Medium, High, Critical)
- Secret rotation with cooldown periods (7 days standard, immediate for critical)
- Deployment tracking across environments
- Secret usage monitoring across services
- Scanning results storage
- Alert system with acknowledgment workflow
- Risk score calculation based on exposure time and severity

**Public Functions**:
- `record-exposure`: Log a discovered secret exposure with severity
- `rotate-secret`: Rotate compromised secrets with reason tracking
- `record-deployment`: Track deployment information
- `create-alert`: Generate alerts for exposed secrets
- `acknowledge-alert`: Mark alerts as acknowledged
- `record-scan`: Store repository scanning results
- `track-secret-usage`: Monitor which services use specific secrets

**Read-Only Functions**:
- `is-secret-exposed`: Check if secret is compromised
- `get-secret-info`: Retrieve complete secret exposure data
- `get-rotation-history`: View secret rotation audit trail
- `get-deployment-info`: Deployment details by ID
- `get-alert-info`: Alert information
- `get-scan-results`: Scanning results by scan ID
- `get-secret-usage`: Secret usage statistics
- `get-total-exposed-secrets`: Count of exposed secrets
- `get-total-rotations`: Total rotations performed
- `get-active-incidents`: Current unresolved incidents
- `get-average-discovery-time`: Average time to discover exposures
- `get-severity-name`: Human-readable severity level
- `calculate-risk-score`: Compute risk based on time and severity
- `is-rotation-allowed`: Check if rotation cooldown has passed

### Technical Implementation

**Code Quality**:
- Clean Clarity syntax following best practices
- Comprehensive error handling with descriptive error codes
- Extensive use of data maps for efficient storage
- Private helper functions for code reusability
- No cross-contract calls or trait dependencies as specified
- All functions properly documented with comments

**Data Structures**:
- Multiple data maps for organized storage
- Counter variables for statistics tracking
- Tuple-based map keys for complex relationships
- Optional types for nullable fields

**Validation**:
- ✅ Both contracts pass `clarinet check` with zero errors
- ✅ 29 warnings (mostly "potentially unchecked data" which is acceptable for educational contracts)
- ✅ Syntactically valid Clarity code
- ✅ Proper line endings (LF format)

## Project Structure

```
Authentication-Reinvention-Workshop/
├── contracts/
│   ├── password-hashing-evolution-stages.clar (365 lines)
│   └── jwt-secret-oops-moment-detector.clar (438 lines)
├── tests/
│   ├── password-hashing-evolution-stages.test.ts
│   └── jwt-secret-oops-moment-detector.test.ts
├── Clarinet.toml (updated with new contracts)
└── README.md
```

## Educational Value

These contracts serve as educational tools demonstrating:

1. **Security Anti-Patterns**: Shows why plaintext and MD5 are insecure
2. **Migration Strategies**: How to progressively upgrade security
3. **Secret Management**: Proper handling of exposed credentials
4. **Incident Response**: Tracking and responding to security breaches
5. **Audit Trails**: Maintaining history for compliance and forensics

## Testing

Run contract validation:
```bash
clarinet check
```

Expected output: ✅ 2 contracts checked, 2 passed

## Configuration Updates

**Clarinet.toml** has been updated to include both new contracts with proper configuration:
- `password-hashing-evolution-stages`
- `jwt-secret-oops-moment-detector`

## Breaking Changes

None - this is the initial implementation of core contracts.

## Notes

⚠️ **Educational Purpose Only**: These contracts intentionally demonstrate security vulnerabilities and should never be used in production environments. They are designed to teach developers about authentication security evolution and common mistakes.

## Checklist

- [x] Contracts implement all specified features
- [x] Code is syntactically valid (clarinet check passes)
- [x] Both contracts exceed 150 lines requirement
- [x] No cross-contract calls or trait usage
- [x] Clean Clarity syntax throughout
- [x] Comprehensive error handling
- [x] Read-only functions for data access
- [x] Comments and documentation included
- [x] Line endings corrected to LF format
- [x] Git commits with proper co-author attribution

## Related

- Main Branch: Contains project initialization and README
- Development Branch: Contains all contract implementations
