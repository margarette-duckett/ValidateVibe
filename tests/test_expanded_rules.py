import pytest

from validatevibe.rules import crypto, injection


@pytest.mark.parametrize('code', [
    "const result = Function('return ' + expr.value)();",
    'const fn = new Function(body);',
    'const fn = Function("a", body);',
    'const fn = Function(`return ${expression}`);',
])
def test_dynamic_function_constructor(code):
    findings = injection.check('sample.js', code)
    assert [(f.rule_id, f.cwe, f.line) for f in findings] == [
        ('VV-INJ-002', 'CWE-95', 1)
    ]


@pytest.mark.parametrize('code', [
    'Function("return 1 + 1");',
    'new Function("a", "return a + 1");',
    'Function();',
    'obj.Function(value);',
    'customFunction(value);',
    '// Function(value);',
])
def test_fixed_or_unrelated_function_is_not_flagged(code):
    assert injection.check('sample.js', code) == []


@pytest.mark.parametrize('method', ['get', 'all', 'run', 'exec'])
def test_direct_sqlite_sql(method):
    code = f'db.{method}("SELECT * FROM users WHERE id = " + id);'
    findings = injection.check('sample.js', code)
    assert [(f.rule_id, f.cwe, f.line) for f in findings] == [
        ('VV-INJ-004', 'CWE-89', 1)
    ]


@pytest.mark.parametrize('method', ['get', 'all', 'run', 'exec'])
def test_indirect_sqlite_sql(method):
    code = 'const query = `SELECT * FROM users WHERE id = ${id}`;\n'
    code += 'const alias = query;\n'
    code += f'db.{method}(alias);'
    findings = injection.check('sample.js', code)
    assert [(f.rule_id, f.line) for f in findings] == [('VV-INJ-004', 3)]
    assert 'line 1' in findings[0].why


@pytest.mark.parametrize('code', [
    'db.get("SELECT * FROM users WHERE id = ?", [id]);',
    'db.all("SELECT * FROM users WHERE name LIKE ?", [`%${name}%`]);',
    'db.run("UPDATE users SET name = ? WHERE id = ?", [name, id]);',
    'db.exec("SELECT 1");',
    'const sql = "SELECT * FROM users WHERE id = ?";\ndb.get(sql, [id]);',
    'let sql = "SELECT * FROM users WHERE id = " + id;\nsql = "SELECT 1";\ndb.get(sql);',
    'app.get("/select/" + route, handler);',
    'cache.get("select" + key);',
    '// db.get("SELECT * FROM users WHERE id = " + id);',
])
def test_safe_or_unrelated_sqlite_calls(code):
    assert injection.check('sample.js', code) == []


@pytest.mark.parametrize('api', ['bcrypt.hash', 'bcrypt.hashSync', 'bcryptjs.hash', 'bcryptjs.hashSync', 'argon2.hash'])
def test_literal_password_argument(api):
    value = 'LocalOnly9!'
    findings = crypto.check('sample.js', f'const hash = {api}("{value}", 10);')
    assert [(f.rule_id, f.cwe, f.line) for f in findings] == [('VV-CRY-001', 'CWE-798', 1)]
    assert value not in findings[0].code
    assert '****' in findings[0].code


@pytest.mark.parametrize('literal', ['"abc"', '"two words"', '"LOCAL_SECRET"', '""', '"a\\\"bc"', '`short`'])
def test_literal_password_bypasses_name_and_length_heuristics(literal):
    findings = crypto.check('sample.js', f'const hash = bcrypt.hash({literal}, 10);')
    assert len(findings) == 1
    assert findings[0].rule_id == 'VV-CRY-001'
    assert '****' in findings[0].code


def test_placeholder_password_argument():
    findings = crypto.check('sample.js', 'const hash = bcrypt.hash("change-me", 10);')
    assert [(f.rule_id, f.severity) for f in findings] == [('VV-CRY-002', 'medium')]
    assert 'change-me' not in findings[0].code


@pytest.mark.parametrize('code', [
    'bcrypt.hash(password, 10);',
    'bcrypt.hash(req.body.password, 10);',
    'bcrypt.hash(process.env.ADMIN_PASSWORD, 10);',
    'bcrypt.hash(`prefix${password}`, 10);',
    'bcrypt.hash("prefix" + password, 10);',
    'crypto.createHash("sha256");',
    'other.hash("LocalOnly9!", 10);',
    '// bcrypt.hash("LocalOnly9!", 10);',
])
def test_nonliteral_or_unrelated_hash_calls(code):
    assert crypto.check('sample.js', code) == []


def test_two_literal_hash_passwords_are_masked_in_both_records():
    findings = crypto.check('sample.js', 'bcrypt.hash("LocalOnly9!", 10); bcrypt.hashSync("SecondOnly8!", 10);')
    assert len(findings) == 2
    assert all('LocalOnly9!' not in f.code and 'SecondOnly8!' not in f.code for f in findings)
