import { evaluateRego } from './index.js';
let pass = 0, fail = 0;
function check(name, policy, input, data, expected) {
  const got = evaluateRego(policy, input, data);
  const ok = JSON.stringify(got) === JSON.stringify(expected);
  if (ok) pass++; else { fail++; console.log('FAIL', name, 'got', JSON.stringify(got), 'want', JSON.stringify(expected)); }
}
check('arith', 'package test\nresult := input.x + data.y * 2', {x:1}, {y:3}, 7);
check('default-allow', 'package test\ndefault result := false\nresult if { input.user == "admin" }', {user:'bob'}, {}, false);
check('allow', 'package test\ndefault result := false\nresult if { input.user == "admin" }', {user:'admin'}, {}, true);
check('else', 'package test\nresult := "big" if { input.n > 10 } else := "small" if { true }', {n:3}, {}, 'small');
check('contains-set', 'package test\nresult contains x if { some x in input.items; x > 2 }', {items:[1,3,5]}, {}, [3,5]);
check('object-rule', 'package test\nresult[k] := v * 2 if { some k, v in input.m }', {m:{a:2,b:3}}, {}, {a:4,b:6});
check('comprehension', 'package test\nresult := [x * x | some x in input.items; x % 2 == 0]', {items:[1,2,3,4]}, {}, [4,16]);
check('set-comp', 'package test\nresult := {x | some x in input.items}', {items:[2,2,1]}, {}, [1,2]);
check('obj-comp', 'package test\nresult := {k: v + 1 | some k, v in input.m}', {m:{a:1}}, {}, {a:2});
check('every', 'package test\nresult if { every x in input.items { x > 0 } }', {items:[1,2]}, {}, true);
check('not', 'package test\ndefault result := true\nresult := false if { not input.ok }', {}, {}, false);
check('function', 'package test\ndouble(x) := x * 2\nresult := double(input.n) + 1', {n:4}, {}, 9);
check('builtins', 'package test\nresult := {"n": count(input.items), "s": sum(input.items), "mx": max(input.items)}', {items:[3,1,4]}, {}, {n:3,s:8,mx:4});
check('strings', 'package test\nresult := concat("-", [upper(input.a), lower(input.b)])', {a:'hi',b:'THERE'}, {}, 'HI-there');
check('in-op', 'package test\nresult if { "admin" in input.roles }', {roles:['user','admin']}, {}, true);
check('ref-iterate', 'package test\nresult contains u.name if { u := input.users[_]; u.age >= 18 }', {users:[{name:'a',age:20},{name:'b',age:10}]}, {}, ['a']);
check('unify-destructure', 'package test\nresult := a + b if { [a, b] := input.pair }', {pair:[3,4]}, {}, 7);
check('helper-rule', 'package test\nadmin if { input.role == "admin" }\nresult := admin', {role:'admin'}, {}, true);
check('data-pkg-ref', 'package test\nhelper := 42\nresult := data.test.helper', {}, {}, 42);
check('object-get', 'package test\nresult := object.get(input, "missing", "fallback")', {}, {}, 'fallback');
check('undefined-null', 'package test\nresult := input.missing', {}, {}, null);
check('comparison-chain', 'package test\nresult := "ok" if { input.n >= 5; input.n <= 10 }', {n:7}, {}, 'ok');
check('set-ops', 'package test\nresult := {1,2,3} & {2,3,4}', {}, {}, [2,3]);
check('nested-ref', 'package test\nresult := input.a.b.c', {a:{b:{c:'deep'}}}, {}, 'deep');
check('with-input', 'package test\ncheck if { input.x == 1 }\nresult := check with input as {"x": 1}', {x:9}, {}, true);
check('sprintf', 'package test\nresult := sprintf("%s=%d", [input.k, input.v])', {k:'n',v:5}, {}, 'n=5');
check('regex', 'package test\nresult if { regex.match("^a+$", input.s) }', {s:'aaa'}, {}, true);
check('sort', 'package test\nresult := sort(input.items)', {items:[3,1,2]}, {}, [1,2,3]);
check('keys', 'package test\nresult := sort(object.keys(input.m))', {m:{b:1,a:2}}, {}, ['a','b']);
check('multi-rule', 'package test\nresult := "a" if { input.x == 1 }\nresult := "b" if { input.x == 2 }', {x:2}, {}, 'b');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
