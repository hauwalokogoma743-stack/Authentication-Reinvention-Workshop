# Authentication-Reinvention-Workshop

> Custom auth system because 'OAuth is too complicated' - now with 15 security vulnerabilities

## Overview

The Authentication-Reinvention-Workshop is a blockchain-based smart contract project built on the Stacks blockchain using Clarity. This project demonstrates the evolution of authentication and password security systems through two core smart contracts that showcase common security pitfalls and their solutions.

## Project Description

This workshop provides a satirical yet educational look at authentication system development, highlighting the journey many developers take from insecure implementations to more robust security practices. The system includes contracts that demonstrate password hashing evolution and JWT secret management issues.

## Smart Contracts

### 1. Password Hashing Evolution Stages

**Contract Name**: `password-hashing-evolution-stages.clar`

This contract demonstrates the evolution of password security practices, showing the progression from plaintext storage through various hashing algorithms to modern secure implementations.

**Features**:
- Password storage evolution tracking (plaintext → MD5 → salted MD5 → bcrypt)
- User authentication with different hashing stages
- Migration system for upgrading password security
- Historical audit trail of password updates
- Security level indicators

### 2. JWT Secret Oops Moment Detector

**Contract Name**: `jwt-secret-oops-moment-detector.clar`

This contract simulates a secret management system that identifies hardcoded secrets in codebases, tracking when developers make the classic mistake of committing secrets to source control.

**Features**:
- Secret scanning and detection
- Breach incident recording
- Time-to-discovery metrics
- Secret rotation tracking
- Alert system for exposed secrets
- Deployment status monitoring

## Technical Stack

- **Blockchain**: Stacks
- **Language**: Clarity
- **Development Tool**: Clarinet
- **Testing Framework**: Vitest
- **Version Control**: Git

## Project Structure

```
Authentication-Reinvention-Workshop/
├── contracts/
│   ├── password-hashing-evolution-stages.clar
│   └── jwt-secret-oops-moment-detector.clar
├── tests/
├── settings/
│   ├── Devnet.toml
│   ├── Testnet.toml
│   └── Mainnet.toml
├── Clarinet.toml
├── package.json
├── vitest.config.js
└── README.md
```

## Getting Started

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) installed
- Node.js and npm (for testing)
- Git

### Installation

1. Clone the repository:
```bash
git clone https://github.com/[username]/Authentication-Reinvention-Workshop.git
cd Authentication-Reinvention-Workshop
```

2. Install dependencies:
```bash
npm install
```

3. Check contract syntax:
```bash
clarinet check
```

### Running Tests

```bash
npm test
```

### Deploying Contracts

For local development:
```bash
clarinet console
```

For testnet deployment, configure your settings in `settings/Testnet.toml` and deploy using Clarinet's deployment plans.

## Contract Usage Examples

### Password Hashing Evolution Stages

```clarity
;; Register a user with initial plaintext password (stage 0)
(contract-call? .password-hashing-evolution-stages register-user "alice" "password123")

;; Migrate user to MD5 hashing (stage 1)
(contract-call? .password-hashing-evolution-stages migrate-user-stage "alice" u1)

;; Authenticate user
(contract-call? .password-hashing-evolution-stages authenticate "alice" "password123")
```

### JWT Secret Oops Moment Detector

```clarity
;; Record a secret exposure incident
(contract-call? .jwt-secret-oops-moment-detector record-exposure "secret123" "main.py" u42)

;; Check if a secret is compromised
(contract-call? .jwt-secret-oops-moment-detector is-secret-exposed "secret123")

;; Rotate an exposed secret
(contract-call? .jwt-secret-oops-moment-detector rotate-secret "secret123" "new-secret-456")
```

## Security Considerations

⚠️ **Educational Purpose**: This project is designed for educational purposes to demonstrate common security anti-patterns. The implementations showcase vulnerabilities intentionally to teach about authentication security evolution.

**Never use these patterns in production**:
- Plaintext password storage
- MD5 for password hashing
- Hardcoded secrets in source code
- Insufficient secret management

## Learning Outcomes

By exploring this project, developers will understand:
1. The evolution of password hashing standards
2. Why certain hashing algorithms are deprecated
3. The importance of proper secret management
4. Common pitfalls in authentication system development
5. Migration strategies for security improvements

## Contributing

Contributions are welcome! Please follow these guidelines:
1. Fork the repository
2. Create a feature branch
3. Write tests for new functionality
4. Ensure all tests pass with `clarinet check`
5. Submit a pull request

## Development Workflow

1. Main branch contains stable releases and initialization files
2. Development branch contains active contract development
3. Feature branches for new functionality
4. All contracts must pass `clarinet check` before merging

## License

MIT License - See LICENSE file for details

## Resources

- [Clarity Language Documentation](https://docs.stacks.co/clarity)
- [Clarinet Documentation](https://docs.hiro.so/clarinet)
- [Stacks Blockchain](https://www.stacks.co/)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

## Acknowledgments

This project is a satirical take on common authentication implementation mistakes, inspired by real-world security incidents and the continuous evolution of security best practices.

## Contact

For questions or issues, please open a GitHub issue in this repository.

---

**Remember**: Authentication security is not a joke in production. Always use established, well-audited authentication libraries and follow current security best practices.
