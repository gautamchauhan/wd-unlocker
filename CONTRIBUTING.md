# Contributing to Disk Unlocker for Western Digital

Thank you for your interest in contributing to Disk Unlocker for Western Digital! This document provides guidelines for contributing to the project.

## How to Contribute

### Reporting Bugs

If you find a bug, please open an issue with:
- A clear, descriptive title
- Steps to reproduce the issue
- Expected vs actual behavior
- Your environment (Linux distribution, kernel version, Rust version, WD drive model)
- Any relevant error messages or logs (e.g. `wd-unlocker list`, `lsblk`)

### Suggesting Enhancements

Enhancement suggestions are welcome! Please:
- Check if the enhancement has already been suggested
- Provide a clear description of the proposed feature
- Explain why this enhancement would be useful
- Include examples if applicable

### Pull Requests

1. **Fork the repository** and create your branch from `main`
2. **Make your changes** following the code style guidelines
3. **Test your changes** thoroughly (`cargo test --workspace`)
4. **Update documentation** if needed
5. **Commit your changes** with clear, descriptive messages
6. **Push to your fork** and submit a pull request

#### Pull Request Guidelines

- Keep changes focused and atomic
- Write clear commit messages
- Keep `wd-unlocker-helper` minimal (no GUI or D-Bus dependencies)
- Update `README.md` / `CHANGELOG.md` if you change functionality
- Ensure `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass

### Code Style

- Format Rust code with `cargo fmt --all`
- Keep `cargo clippy --workspace --all-targets -- -D warnings` clean
- Zeroize secrets (`zeroize::Zeroizing`) and never pass passwords via argv, environment variables, or shell strings
- Keep functions focused and well-tested

### Development Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/gautamchauhan/wd-unlocker.git
   cd wd-unlocker
   ```

2. Build and run tests:
   ```bash
   cargo test --workspace
   cargo clippy --workspace --all-targets -- -D warnings
   ```

3. Install binaries, udev rule, and `CAP_SYS_RAWIO` helper once (for non-root hardware testing):
   ```bash
   ./install.sh
   ```

4. Run locally during development:
   ```bash
   cargo run -p wd-unlocker
   cargo run -p wd-unlocker -- --preview locked-filled --theme dark
   ```

## Code of Conduct

This project follows a Code of Conduct. By participating, you are expected to uphold this code. Please report unacceptable behavior to thisisgautamchauhan@gmail.com.

## Questions?

Feel free to open an issue for any questions about contributing!

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
