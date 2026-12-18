use super::*;
use serde_json::json;
use tenon_client::{
    Config,
    runtime::{Op, Tx},
};

impl Host {
    fn activate(&mut self) {
        static CLIENT: std::sync::LazyLock<Client> = std::sync::LazyLock::new(|| {
            let ca = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj /CN=ca -days 1";
            let pem = std::process::Command::new("openssl")
                .args(ca.split_whitespace())
                .output()
                .unwrap();
            Client::new(&Config {
                servers: vec!["localhost:1".into()],
                ca: String::from_utf8(pem.stdout).unwrap(),
                ..Default::default()
            })
            .unwrap()
        });
        let mut tx = CLIENT.begin();
        // Seed the same watch indices the runtime supplies to the interpreter.
        for watch in &self.watches {
            let api = Api::<Obj>::new(&CLIENT, "v1", watch);
            tx.delete(&api, &(String::new(), "seed".into())).unwrap();
        }
        tx.buffer().writes.clear();
        self.active = Some(Box::new(tx));
    }

    fn buffer(&mut self) -> &mut Tx {
        self.active.as_mut().unwrap().buffer()
    }

    fn batch(&mut self) -> ReadBatch {
        let Some(Request::Read(batch, None)) = self.request.take() else {
            panic!("expected a batch without a stream");
        };
        batch
    }
}

impl Script {
    fn resume(&self, t: &Thread, vals: &[Option<Value>]) -> Result<bool, String> {
        self.resume_read(t, self.read_args(vals, None)?)
    }

    // Lua runs synchronously, outside Tokio time. Expire the active callback
    // at a chosen instruction and let the real hook and wrappers enforce it.
    fn install_expiry(&self) {
        let budget = self.budget.clone();
        let expire = self
            .lua
            .create_function(move |_, ()| {
                *budget.deadline.lock().unwrap() = Instant::now() - Duration::from_secs(1);
                Ok(())
            })
            .unwrap();
        self.lua.globals().set("expire", expire).unwrap();
    }
}

fn script(source: &str) -> Result<Script, String> {
    let host = Host::new(vec!["a".into(), "b".into()]);
    Script::new("t", source, host, 16 << 20, Duration::from_secs(1))
}

/// Runs a reconcile of `key` that reads nothing.
fn reconcile(s: &Script, key: &str) -> Result<bool, String> {
    s.resume_read(&s.start()?, key)
}

#[tokio::test(start_paused = true)]
async fn an_async_resume_gets_a_fresh_instruction_budget() {
    let script = script("function reconcile() end").unwrap();
    script.install_expiry();
    let lua = &script.lua;
    let wait = crate::fleet::register(lua, || {
        lua.create_async_function(|_, ()| async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(())
        })
    })
    .unwrap();
    // Use up the previous poll's budget immediately before yielding. The
    // instruction hook must accept work after the I/O completes.
    let call = lua.load("local wait = ...; expire(); wait(); for i=1,100000 do end");
    script
        .budget
        .drive(call.call_async::<()>(wait))
        .await
        .unwrap();
}

#[test]
fn url_keys_require_two_object_names() {
    assert_eq!(url_key("team.1/a-b").unwrap(), ("team.1", "a-b"));
    for key in ["a", "/a", "ns/", "ns/a/b", "../a", "tenant:ns/a", "ns/a?x"] {
        assert!(url_key(key).is_err(), "{key}");
    }
}

#[test]
fn formats_and_parses_time() {
    for (t, s) in [
        (0, "1970-01-01T00:00:00Z"),
        (951_825_600, "2000-02-29T12:00:00Z"),
        (1_798_761_599, "2026-12-31T23:59:59Z"),
        (-86_400, "1969-12-31T00:00:00Z"),
    ] {
        assert_eq!(rfc3339(t), s);
        assert_eq!(time(s), Some(t));
    }
    assert_eq!(time("2000-02-29T13:30:00.25+01:30"), Some(951_825_600));
    assert_eq!(time("2000-02-29T10:00:00-02:00"), Some(951_825_600));
    for bad in [
        "",
        "2000-02-29",
        "2000-13-01T00:00:00Z",
        "2000-02-29T12:00:00",
        "x",
    ] {
        assert_eq!(time(bad), None, "{bad}");
    }
}

#[test]
fn sandbox() {
    let e = script("x = 1").err().unwrap();
    assert_eq!(e, "the script defines no reconcile function");
    let e = script("function reconcile(k) end\nlocal x = ")
        .err()
        .unwrap();
    assert!(e.starts_with("t:2:"), "{e}");
    let s = script(
        "function reconcile(k)
           if k == 'loop' then expire(); for i=1,100000 do end end
           if k == 'mem' then local t = {} for i = 1, 1e9 do t[i] = i end end
           if k == 'io' then return io.open('/etc/passwd') end
           if k == 'load' then return load('return 1')() end
           if k == 'bad' then create('nope', {}) end
           if k == 'get' then get('a') end
           if k == 'fail' then error('asked to fail') end
           assert(require == nil and dofile == nil and os == nil and debug == nil)
           assert(coroutine == nil and read == nil)
           assert(begin == nil and append == nil and subscribe == nil and sleep == nil)
         end
         function changed(w, m) get('a', 'x') end",
    )
    .unwrap();
    s.install_expiry();
    assert_eq!(reconcile(&s, "ok"), Ok(true));
    let e = reconcile(&s, "loop").unwrap_err();
    assert!(e.contains("longer than 1s"), "{e}");
    let e = reconcile(&s, "mem").unwrap_err();
    assert!(e.contains("memory"), "{e}");
    assert!(reconcile(&s, "io").is_err());
    assert!(reconcile(&s, "load").is_err());
    let e = reconcile(&s, "bad").unwrap_err();
    assert!(e.contains("only work in reconcile"), "{e}");
    let e = s.changed("a", &Meta::default(), Some(true)).unwrap_err();
    assert!(e.contains("only work in reconcile"), "{e}");
    s.host().activate();
    let e = reconcile(&s, "bad").unwrap_err();
    assert_eq!(e, "t:6: no watch named \"nope\"");
    let e = reconcile(&s, "get").unwrap_err();
    assert_eq!(e, "t:7: get: expected watch, key, ...");
    assert_eq!(reconcile(&s, "fail").unwrap_err(), "t:8: asked to fail");
    // Still usable after errors.
    assert_eq!(reconcile(&s, "ok"), Ok(true));
}

#[test]
fn pcall_timeout() {
    let s = script(
        "function reconcile(k)
           if k == 'pcall' then
             pcall(function() expire(); for i=1,100000 do end end)
           elseif k == 'xpcall' then
             xpcall(function() expire(); for i=1,100000 do end end, function() return 'caught' end)
           else
             local ok, e = pcall(function() error('boom', 0) end)
             assert(not ok and e == 'boom')
             local ok2, e2 = xpcall(function() error('x', 0) end,
               function() return 'handled' end)
             assert(not ok2 and e2 == 'handled')
           end
         end",
    )
    .unwrap();
    s.install_expiry();
    for k in ["pcall", "xpcall"] {
        let e = reconcile(&s, k).unwrap_err();
        assert!(e.contains("longer than 1s"), "{e}");
    }
    // Ordinary errors are still catchable.
    assert_eq!(reconcile(&s, "ok"), Ok(true));
}

#[test]
fn reentrant_reads() {
    let s = script(
        r#"
        function reconcile(k)
          local t = setmetatable({}, {__index = function()
            queue("x")
            return "get"
          end})
          reads(t)
        end"#,
    )
    .unwrap();
    s.host().activate();
    let e = reconcile(&s, "k").unwrap_err();
    assert!(e.contains("reads: item 1"), "{e}");
    assert!(s.host().queued.is_empty(), "the metamethod did not run");
}

#[test]
fn pattern_budget() {
    let s = script(
        r#"
        function reconcile(k)
          assert(string.find == nil and string.gmatch == nil)
          assert(string.gsub == nil and string.rep == nil)
          if k == "long" then
            local t = {}
            for i = 1, 1000 do t[i] = "a" end
            return string.match(table.concat(t), "a*a*a*b")
          elseif k == "num" then
            return string.match(123, "a?a?a?a?a?b")
          end
          local a, b, c, d = string.match("1.2.3.4", "^(%d+)%.(%d+)%.(%d+)%.(%d+)")
          assert(a == "1" and b == "2" and c == "3" and d == "4")
          local ns, name = string.match("ns/name", "^(.-)/(.*)$")
          assert(ns == "ns" and name == "name")
        end"#,
    )
    .unwrap();
    for k in ["long", "num"] {
        let e = reconcile(&s, k).unwrap_err();
        assert!(e.contains("pattern too complex"), "{e}");
    }
    assert_eq!(reconcile(&s, "ok"), Ok(true));
}

#[test]
fn batched_reads() {
    let s = script(
        r#"
        function reconcile(k)
          local p, items, missing = reads(
            {"get", "a", k},
            {"list", "b", "by-owner", k, 2},
            {"get", "a", "missing"})
          patch("a", k, {status = {n = #items, have = p ~= nil, none = missing == nil}})
        end"#,
    )
    .unwrap();
    s.host().activate();
    let t = s.start().unwrap();
    assert_eq!(s.resume_read(&t, "p"), Ok(false));
    let mut batch = ReadBatch::with_capacity(3);
    batch.get(0, "p".into(), true);
    batch.list(1, "by-owner".into(), vec!["p".into(), 2.into()], true);
    batch.get(0, "missing".into(), true);
    assert_eq!(s.host().batch(), batch);
    let p = json!({"metadata": {"name": "p", "resourceVersion": "5"}, "spec": {"n": 7}});
    let items = json!([{"metadata": {"name": "old"}, "spec": {"n": 2}}]);
    let vals = vec![Some(p), Some(items), None];
    assert_eq!(s.resume(&t, &vals), Ok(true));
    let writes = std::mem::take(&mut s.host().buffer().writes);
    match &writes[&(0, "p".to_string())] {
        Op::Patch(p) => {
            assert_eq!(p, &json!({"status": {"n": 1, "have": true, "none": true}}));
        }
        _ => panic!("not a patch"),
    }
}

#[test]
fn expects_a_version() {
    let s = script(
        r#"
        function reconcile(k)
          expect("a", k, "7")
          patch("a", k, {status = {n = 1}})
        end"#,
    )
    .unwrap();
    s.host().activate();
    assert_eq!(reconcile(&s, "p"), Ok(true));
    let expected = std::mem::take(&mut s.host().buffer().expected);
    assert_eq!(expected[&(0, "p".to_string())], "7");
    // Outside a reconcile it is part of the commit, so it fails like a write.
    let s = script("function reconcile(k) end").unwrap();
    let e = s
        .lua
        .globals()
        .get::<Function>("expect")
        .unwrap()
        .call::<()>(("a", "p", "7"))
        .unwrap_err();
    assert!(e.to_string().contains("only work in reconcile"), "{e}");
    let s = script("function reconcile(k) expect('a', k, '') end").unwrap();
    s.host().activate();
    let e = reconcile(&s, "p").unwrap_err();
    assert!(e.contains("resourceVersion"), "{e}");
    // A version is a decimal number; a number is taken as one.
    let s = script("function reconcile(k) expect('a', k, 'x') end").unwrap();
    s.host().activate();
    let e = reconcile(&s, "p").unwrap_err();
    assert!(e.contains("decimal number"), "{e}");
    let s = script("function reconcile(k) expect('a', k, 7) end").unwrap();
    s.host().activate();
    assert_eq!(reconcile(&s, "p"), Ok(true));
    assert_eq!(s.host().buffer().expected[&(0, "p".to_string())], "7");
    // A second version for the same key is an error, not silently ignored.
    let s = script(
        r#"
        function reconcile(k)
          expect("a", k, "7")
          expect("a", k, "8")
        end"#,
    )
    .unwrap();
    s.host().activate();
    let e = reconcile(&s, "p").unwrap_err();
    assert!(e.contains("already expects version 7"), "{e}");
    // The same version again is fine.
    let s = script(
        r#"
        function reconcile(k)
          expect("a", k, "7")
          expect("a", k, "7")
        end"#,
    )
    .unwrap();
    s.host().activate();
    assert_eq!(reconcile(&s, "p"), Ok(true));
    assert_eq!(s.host().buffer().expected.len(), 1);
}

#[test]
fn empty_and_bad_reads() {
    let s = script(
        r#"
        function reconcile(k)
          local a, b = reads()
          patch("a", k, {status = {none = a == nil and b == nil}})
        end"#,
    )
    .unwrap();
    s.host().activate();
    assert_eq!(reconcile(&s, "p"), Ok(true));
    assert!(s.host().request.is_none(), "an empty batch sends nothing");
    let writes = std::mem::take(&mut s.host().buffer().writes);
    match &writes[&(0, "p".to_string())] {
        Op::Patch(p) => assert_eq!(p, &json!({"status": {"none": true}})),
        _ => panic!("not a patch"),
    }

    for (src, want) in [
        (
            "function reconcile(k) reads({\"get\", \"a\", k, 1}) end",
            "reads: item 1: get takes a watch and a key",
        ),
        (
            "function reconcile(k) reads({\"list\", \"a\"}) end",
            "reads: item 1: list takes a watch and an index",
        ),
        (
            "function reconcile(k) reads({\"put\", \"a\", k}) end",
            "reads: item 1: kind must be get, list, stream or peek",
        ),
        (
            "function reconcile(k) reads(1) end",
            "reads: item 1: expected a table of kind, watch, ...",
        ),
        (
            "function reconcile(k) reads({\"get\", \"nope\", k}) end",
            "reads: item 1: no watch named \"nope\"",
        ),
    ] {
        let s = script(src).unwrap();
        s.host().activate();
        let e = reconcile(&s, "k").unwrap_err();
        assert!(e.contains(want), "{e:?}");
    }
}

#[test]
fn reads_and_writes() {
    let s = script(
        r#"
        seen = {}
        function changed(w, m, exists)
          assert(exists == ({x = true, y = false})[m.name])
          if exists == nil then return end
          table.insert(seen, w .. " " .. key(m))
          queue(key(m), 5)
          if w == "b" then resync() end
        end
        function reconcile(k)
          local p, missing = get("a", k, "b", "missing")
          assert(missing == nil)
          local n = 0
          for _, c in ipairs(list("b", "by-owner", k, 2)) do n = n + c.spec.n end
          patch("a", k, {status = {total = n, gone = null}, spec = {n = p.spec.n, l = copy(p.spec.l)}})
          patch("a", k, {status = {more = 1}})
          patch("a", k, {spec = {n = p.spec.n}})
          create("a", {metadata = {name = k .. "-child", labels = {x = "y"}}, spec = {n = 1.0}})
          patch("a", k .. "-child", {spec = {m = 2}})
          create("a", p)
          create("b", {metadata = {name = "global"}, spec = {n = 0}})
          delete("b", "old")
          delete("b", "missing")
          patch("b", "blind", {spec = {x = 1}})
          patch("b", "blind", {spec = {y = 2}})
          queue(k, 5)
        end"#,
    )
    .unwrap();
    let meta = |name: &str| Meta {
        name: name.into(),
        namespace: "ns".into(),
        ..Meta::default()
    };
    s.changed("a", &meta("x"), Some(true)).unwrap();
    s.changed("b", &meta("y"), Some(false)).unwrap();
    s.changed("a", &meta("z"), None).unwrap();
    let mut host = s.host();
    assert_eq!(
        host.queued,
        [("ns/x".to_string(), 5.0), ("ns/y".to_string(), 5.0)]
    );
    assert!(std::mem::take(&mut host.resync));
    host.queued.clear();
    host.activate();
    drop(host);

    let t = s.start().unwrap();
    assert_eq!(s.resume_read(&t, "p"), Ok(false));
    let mut batch = ReadBatch::with_capacity(2);
    batch.get(0, "p".into(), true);
    batch.get(1, "missing".into(), true);
    assert_eq!(s.host().batch(), batch);
    let p = json!({"metadata": {"name": "p", "resourceVersion": "5"},
        "spec": {"n": 7, "l": []}, "status": {"gone": true}});
    let mut host = s.host();
    host.buffer().seen.insert((0, "p".into()), Some(p.clone()));
    host.buffer().seen.insert((1, "missing".into()), None);
    drop(host);
    assert_eq!(s.resume(&t, &[Some(p), None]), Ok(false));
    let mut batch = ReadBatch::with_capacity(1);
    batch.list(1, "by-owner".into(), vec!["p".into(), 2.into()], true);
    assert_eq!(s.host().batch(), batch);
    let old = json!({"metadata": {"name": "old"}, "spec": {"n": 3}});
    s.host()
        .buffer()
        .seen
        .insert((1, "old".into()), Some(old.clone()));
    let items = json!([{"spec": {"n": 2}},old]);
    assert_eq!(s.resume(&t, &[Some(items)]), Ok(true));

    let mut host = s.host();
    let writes = std::mem::take(&mut host.buffer().writes);
    let ops: Vec<(usize, &str, String)> = writes
        .iter()
        .map(|((w, k), op)| {
            let op = match op {
                Op::Create(o) => format!("create {o}"),
                Op::Patch(p) => format!("patch {p}"),
                Op::Delete => "delete".into(),
            };
            (*w, k.as_str(), op)
        })
        .collect();
    let child = json!({"metadata": {"name": "p-child", "labels": {"x": "y"}},
        "spec": {"n": 1, "m": 2}});
    assert_eq!(
        ops,
        [
            (
                0,
                "p",
                format!(
                    "patch {}",
                    json!({"status": {"total": 5, "gone": null, "more": 1}, "spec": {"n": 7, "l": []}})
                )
            ),
            (0, "p-child", format!("create {child}")),
            (
                1,
                "blind",
                format!("patch {}", json!({"spec": {"x": 1, "y": 2}}))
            ),
            (
                1,
                "global",
                format!(
                    "create {}",
                    json!({"metadata": {"name": "global"}, "spec": {"n": 0}})
                )
            ),
            (1, "old", "delete".into()),
        ]
    );
    assert_eq!(host.queued, [("p".to_string(), 5.0)]);
    drop(host);
    let seen: Vec<String> = s.lua.globals().get::<Vec<String>>("seen").unwrap();
    assert_eq!(seen, ["a ns/x", "b ns/y"]);
}

#[test]
fn gc_metamethods_are_rejected() {
    let s = script(
        r#"
        function reconcile(k)
          local t = setmetatable({}, {__gc = function() while true do end end})
        end"#,
    )
    .unwrap();
    let e = reconcile(&s, "x").unwrap_err();
    assert!(e.contains("__gc"), "{e}");
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn only_explicit_local_intents_reach_the_extension() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Response;

    let (_, client, mut calls) = crate::peer::peer().await;
    let watches: Vec<WatchSpec> = serde_json::from_value(json!([
        {"name":"boxes","apiVersion":"compute.tenon.io/v1alpha1","resource":"sandboxes","namespace":"default"},
        {"name":"inventory","apiVersion":"compute.tenon.io/v1alpha1","resource":"sandboxes","platform":true},
        {"name":"other","apiVersion":"example.org/v1","resource":"sandboxes"}
    ])).unwrap();
    let mut host = Host::new(watches.iter().map(|w| w.name.clone()).collect());
    host.bind_subresources(&watches, &client.tenant("t"));
    let script = Script::new("test", r#"
        local box = 'default/b'
        local intent = {uid='u', revision=9, id='i', cancel=2}
        assert(not pcall(steer, 'boxes', box, intent)) -- outside reconcile
        function reconcile(test)
          if test == 'invalid' then
            for _, w in ipairs({'other','inventory','unknown'}) do
              assert(not pcall(steer, w, box, intent))
            end
            for _, k in ipairs({'b','t:default/b','elsewhere/b','default/..','default/b/x','default/b?x','default/%2f'}) do
              assert(not pcall(steer, 'boxes', k, intent))
            end
            for _, change in ipairs({{uid=''}, {revision=-1}, {revision=1.5}, {id=' '}, {id=7},
                {prompt='x'}, {prompt=null}, {cancel=-1}, {extra=1}}) do
              local bad = copy(intent)
              for k,v in pairs(change) do bad[k] = v end
              assert(not pcall(steer, 'boxes', box, bad))
            end
            local bad = {uid='u', revision=9, id='a'}
            for _, a in ipairs({{request='r'}, {'r','opt'}, {request='r',option='o',extra=1}}) do
              bad.answer = a
              assert(not pcall(steer, 'boxes', box, bad))
            end
            for k in pairs(intent) do
              local bad = copy(intent)
              bad[k] = nil
              assert(not pcall(steer, 'boxes', box, bad))
            end
            patch('boxes', box, {status={intent=intent}})
            assert(not pcall(steer, 'boxes', box, intent))
            return
          end
          local input = test == 409 and intent or {uid='u', revision=9, id='a', answer={request='req', option='no'}}
          local r, code, message = steer('boxes', box, input)
          assert(not r and code == test and #message > 0)
        end
    "#, host, 1 << 20, Duration::from_secs(1)).unwrap();
    script.host().activate();
    assert!(
        script
            .resume_read(&script.start().unwrap(), "invalid")
            .unwrap()
    );
    script.host().activate();
    for (status, body, code) in [
        (409, "turn is not active", 409),
        (403, "denied", 403),
        (200, r#"{"id":"a","revision":11}"#, 502),
        (200, "", 503),
    ] {
        let thread = script.start().unwrap();
        assert!(!script.resume_read(&thread, code).unwrap());
        let Some(Request::Steer(req)) = script.host().request.take() else {
            panic!("expected a steering request");
        };
        let api = async {
            let (req, reply) = calls.recv().await.unwrap();
            let data = req.into_body().collect().await.unwrap().to_bytes();
            let value: Value = serde_json::from_slice(&data).unwrap();
            if status == 409 {
                assert_eq!(
                    value,
                    json!({"uid":"u", "revision":9, "id":"i", "cancel":2})
                );
            } else {
                assert_eq!(
                    value,
                    json!({"uid":"u", "revision":9, "id":"a", "answer":{"request":"req", "option":"no"}})
                );
            }
            reply
                .send(
                    Response::builder()
                        .status(status)
                        .body(Full::new(Bytes::from(body)))
                        .unwrap(),
                )
                .unwrap();
        };
        let (vals, ()) = tokio::join!(req.send(), api);
        assert!(script.resume(&thread, &vals).unwrap());
    }
}
