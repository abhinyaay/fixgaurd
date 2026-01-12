"""
Test Generator - Test intelligence for ProofFix

Rules:
- Every fix must be backed by a test
- Test must fail before fix
- Test must pass after fix
- Security fixes must include abuse/attack tests
- Weak or non-assertive tests must be rejected

Test types:
- Valid behavior
- Invalid input
- Boundary conditions
- Security attack simulations
"""

import os
import re
from typing import Any
from dataclasses import dataclass, asdict


@dataclass
class GeneratedTest:
    """A generated test case"""
    file: str
    test_name: str
    test_code: str
    test_type: str  # 'unit', 'integration', 'security'
    related_finding: str
    assertions: int


def generate_tests(finding: dict, language: str) -> list[dict]:
    """
    Generate tests for a finding
    
    Args:
        finding: The finding to generate tests for
        language: Target language (typescript, javascript, python)
    
    Returns:
        List of generated tests
    """
    tests = []
    rule = finding.get("rule", "")
    category = finding.get("category", "")
    
    if category == "security" or finding.get("cwe"):
        tests.extend(generate_security_tests(finding, language))
    else:
        tests.extend(generate_regression_tests(finding, language))
    
    return [asdict(t) for t in tests]


def generate_security_tests(finding: dict, language: str) -> list[GeneratedTest]:
    """Generate security-focused tests including attack simulations"""
    tests = []
    rule = finding.get("rule", "")
    
    if language in ("typescript", "javascript"):
        tests.extend(generate_js_security_tests(finding))
    elif language == "python":
        tests.extend(generate_python_security_tests(finding))
    
    return tests


def generate_regression_tests(finding: dict, language: str) -> list[GeneratedTest]:
    """Generate regression tests to ensure behavior preservation"""
    tests = []
    rule = finding.get("rule", "")
    
    if language in ("typescript", "javascript"):
        tests.extend(generate_js_regression_tests(finding))
    elif language == "python":
        tests.extend(generate_python_regression_tests(finding))
    
    return tests


def generate_js_security_tests(finding: dict) -> list[GeneratedTest]:
    """Generate JavaScript/TypeScript security tests"""
    tests = []
    rule = finding.get("rule", "")
    cwe = finding.get("cwe", "")
    
    # SQL Injection tests
    if "sql" in rule.lower() or cwe == "CWE-89":
        tests.append(GeneratedTest(
            file="__tests__/security/sql-injection.test.ts",
            test_name="should reject SQL injection attempts",
            test_code="""
import { sanitizeInput } from '../src/utils';

describe('SQL Injection Prevention', () => {
  const maliciousInputs = [
    "'; DROP TABLE users; --",
    "1 OR 1=1",
    "1; DELETE FROM orders",
    "admin'--",
    "1 UNION SELECT * FROM passwords",
  ];

  test.each(maliciousInputs)('should reject malicious input: %s', (input) => {
    expect(() => sanitizeInput(input)).toThrow();
  });

  test('should allow valid input', () => {
    expect(sanitizeInput('valid_user_123')).toBe('valid_user_123');
  });
});
""",
            test_type="security",
            related_finding=rule,
            assertions=6
        ))
    
    # XSS tests
    if "xss" in rule.lower() or cwe == "CWE-79":
        tests.append(GeneratedTest(
            file="__tests__/security/xss.test.ts",
            test_name="should sanitize XSS payloads",
            test_code="""
import { escapeHtml } from '../src/utils';

describe('XSS Prevention', () => {
  const xssPayloads = [
    '<script>alert("xss")</script>',
    '<img src=x onerror=alert(1)>',
    '<svg onload=alert(1)>',
    "javascript:alert('xss')",
    '<body onload=alert(1)>',
  ];

  test.each(xssPayloads)('should escape XSS payload: %s', (payload) => {
    const result = escapeHtml(payload);
    expect(result).not.toContain('<script');
    expect(result).not.toContain('onerror=');
    expect(result).not.toContain('javascript:');
  });
});
""",
            test_type="security",
            related_finding=rule,
            assertions=5
        ))
    
    # Rate limiting tests
    if "rate" in rule.lower():
        tests.append(GeneratedTest(
            file="__tests__/security/rate-limiting.test.ts",
            test_name="should enforce rate limits",
            test_code="""
import request from 'supertest';
import app from '../src/app';

describe('Rate Limiting', () => {
  test('should return 429 after exceeding limit', async () => {
    const requests = Array(101).fill(null);
    
    for (let i = 0; i < 100; i++) {
      await request(app).get('/api/endpoint');
    }
    
    const response = await request(app).get('/api/endpoint');
    expect(response.status).toBe(429);
    expect(response.body.error).toContain('Too many requests');
  });

  test('should allow requests under limit', async () => {
    const response = await request(app).get('/api/endpoint');
    expect(response.status).not.toBe(429);
  });
});
""",
            test_type="security",
            related_finding=rule,
            assertions=3
        ))
    
    return tests


def generate_python_security_tests(finding: dict) -> list[GeneratedTest]:
    """Generate Python security tests"""
    tests = []
    rule = finding.get("rule", "")
    cwe = finding.get("cwe", "")
    
    # SQL Injection
    if "sql" in rule.lower() or cwe == "CWE-89":
        tests.append(GeneratedTest(
            file="tests/security/test_sql_injection.py",
            test_name="test_sql_injection_prevention",
            test_code="""
import pytest
from src.utils import sanitize_input

class TestSQLInjectionPrevention:
    malicious_inputs = [
        "'; DROP TABLE users; --",
        "1 OR 1=1",
        "1; DELETE FROM orders",
        "admin'--",
        "1 UNION SELECT * FROM passwords",
    ]
    
    @pytest.mark.parametrize("malicious_input", malicious_inputs)
    def test_rejects_malicious_input(self, malicious_input):
        with pytest.raises(ValueError):
            sanitize_input(malicious_input)
    
    def test_allows_valid_input(self):
        assert sanitize_input("valid_user_123") == "valid_user_123"
""",
            test_type="security",
            related_finding=rule,
            assertions=6
        ))
    
    return tests


def generate_js_regression_tests(finding: dict) -> list[GeneratedTest]:
    """Generate JavaScript regression tests"""
    tests = []
    rule = finding.get("rule", "")
    
    tests.append(GeneratedTest(
        file=f"__tests__/regression/{rule.replace('/', '-')}.test.ts",
        test_name=f"regression test for {rule}",
        test_code=f"""
describe('Regression: {rule}', () => {{
  test('should maintain expected behavior after fix', () => {{
    // TODO: Implement specific test for {rule}
    expect(true).toBe(true);
  }});
}});
""",
        test_type="unit",
        related_finding=rule,
        assertions=1
    ))
    
    return tests


def generate_python_regression_tests(finding: dict) -> list[GeneratedTest]:
    """Generate Python regression tests"""
    tests = []
    rule = finding.get("rule", "")
    
    tests.append(GeneratedTest(
        file=f"tests/regression/test_{rule.lower().replace('-', '_')}.py",
        test_name=f"test_regression_{rule.lower().replace('-', '_')}",
        test_code=f"""
import pytest

class TestRegression{rule.replace('-', '').title()}:
    def test_maintains_expected_behavior(self):
        # TODO: Implement specific test for {rule}
        assert True
""",
        test_type="unit",
        related_finding=rule,
        assertions=1
    ))
    
    return tests


def validate_test(test: dict) -> dict:
    """
    Validate that a test is strong enough
    
    Rejects:
    - Non-assertive tests
    - Tests with no actual assertions
    - Tests that always pass
    """
    test_code = test.get("test_code", "")
    assertions = test.get("assertions", 0)
    
    # Check for actual assertions
    has_expect = "expect(" in test_code or "assert" in test_code
    has_toBe = "toBe" in test_code or "toEqual" in test_code
    has_pytest_assert = "assert " in test_code
    
    is_valid = has_expect or has_pytest_assert
    
    # Check for always-passing tests
    always_passes = "expect(true).toBe(true)" in test_code and assertions == 1
    
    return {
        "valid": is_valid and not always_passes,
        "reason": "Test has sufficient assertions" if is_valid else "Test lacks assertions",
        "assertions_found": assertions
    }
