package verifier

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignedSchemaViolation(t *testing.T) {
	files, _ := bundleFixture(t)
	var line []byte
	for name, raw := range files {
		if strings.HasPrefix(name, "runs/") {
			line = bytes.Split(raw, []byte{'\n'})[0]
		}
	}
	r, err := decodeRecord(line)
	if err != nil {
		t.Fatal(err)
	}
	d := r.ev["data"].(map[string]any)
	delete(d, "identity")
	canonical, _ := Canonical(r.ev)
	r.rec["hash"] = SHA256Hex(canonical)
	seed := sha256.Sum256([]byte("test signer seed"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	spki, _ := x509.MarshalPKIXPublicKey(priv.Public())
	message := map[string]any{"t": "tracekit.record.v2", "alg": "ed25519", "kid": r.rec["kid"], "hash": r.rec["hash"]}
	for _, k := range []string{"log_id", "seq", "prev_hash", "tenant", "run_id", "run_seq", "run_prev_hash"} {
		message[k] = r.ev[k]
	}
	msg, _ := Canonical(message)
	r.rec["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	raw, _ := json.Marshal(r.rec)
	if _, err := VerifyRecord(raw, spki); err != nil {
		t.Fatalf("mutation must remain cryptographically authentic: %v", err)
	}
	mutated, err := decodeRecord(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkRecord(mutated, raw, map[string]recordedKey{SHA256Hex(spki): {spki: spki}}); err == nil {
		t.Fatal("accepted authenticated event missing required identity")
	}
}

func TestHumanApprovalSchema(t *testing.T) {
	files, err := ReadBundle(readGolden(t, "v2/approval.tkb"))
	if err != nil {
		t.Fatal(err)
	}
	var approval map[string]any
	for name, raw := range files {
		if !strings.HasPrefix(name, "runs/") {
			continue
		}
		lines, e := readLines(raw)
		if e != nil {
			t.Fatal(e)
		}
		for _, line := range lines {
			r, e := decodeRecord(line)
			if e != nil {
				t.Fatal(e)
			}
			if r.ev["type"] == "approval" {
				approval = r.ev
			}
		}
	}
	if approval == nil {
		t.Fatal("no approval record")
	}
	if err := ValidateEvent(approval); err != nil {
		t.Fatal(err)
	}
	data := approval["data"].(map[string]any)
	approver := data["approver"]
	delete(data, "approver")
	if err := ValidateEvent(approval); err == nil {
		t.Fatal("accepted human approval without approver")
	}
	data["approver"] = approver
	data["decision"] = "allow"
	if err := ValidateEvent(approval); err == nil {
		t.Fatal("accepted invalid human approval decision")
	}
}

func TestTimestampMalformedDER(t *testing.T) {
	for _, raw := range [][]byte{nil, {0x30}, {0x30, 0x80}, {0x30, 3, 2, 1, 0}, {0x30, 0xff, 0xff}, {0x30, 2, 0x30, 0}} {
		if _, err := verifyTimestamp(raw, []byte("note"), map[string]any{}); err == nil {
			t.Fatalf("accepted malformed timestamp %x", raw)
		}
	}
}

func TestV1CanonicalNumbersAndKeyOrder(t *testing.T) {
	for input, want := range map[string]string{
		`{"n":2.0}`:                     `{"n":2.0}`,
		`{"n":2.0,"s":"1e3"}`:           `{"n":2,"s":"1e3"}`,
		`{"n":1e-5}`:                    `{"n":0.00001}`,
		`{"n":-0.0}`:                    `{"n":-0.0}`,
		`{"\ud83d\ude00":1,"\ue000":2}`: "{\"\ue000\":2,\"😀\":1}",
	} {
		v, err := ParseStrict([]byte(input))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := v1Canonical(v)
		if err != nil || string(raw) != want {
			t.Fatalf("v1 canonical %s: %s, %v; want %s", input, raw, err, want)
		}
	}
}

func TestEmptyV1WitnessCannotAnchor(t *testing.T) {
	bundle := readGolden(t, "v1/demo-run.tkb")
	for _, witness := range [][]byte{[]byte{}, []byte("\n  \n")} {
		r := VerifyV1(bundle, nil, witness)
		if r.ExitCode != 0 || !strings.Contains(r.Integrity, "UNANCHORED") {
			t.Fatalf("empty witness anchored evidence: %+v", r)
		}
		if len(r.Checks) == 0 {
			t.Fatal("missing empty witness warning")
		}
	}
}

func fixtureWithWarning(t *testing.T, typ string, data map[string]any) ([]byte, []byte) {
	t.Helper()
	files, trust := bundleFixture(t)
	var name string
	for n := range files {
		if strings.HasPrefix(n, "runs/") {
			name = n
		}
	}
	lines, err := readLines(files[name])
	if err != nil {
		t.Fatal(err)
	}
	first, err := decodeRecord(lines[0])
	if err != nil {
		t.Fatal(err)
	}
	warning, err := decodeRecord(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("test signer seed"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	sign := func(r map[string]any) ([]byte, string) {
		ev := r["event"].(map[string]any)
		raw, _ := Canonical(ev)
		hash := SHA256Hex(raw)
		r["hash"] = hash
		msg := map[string]any{"t": "tracekit.record.v2", "alg": "ed25519", "kid": r["kid"], "hash": hash}
		for _, key := range []string{"log_id", "seq", "prev_hash", "tenant", "run_id", "run_seq", "run_prev_hash"} {
			msg[key] = ev[key]
		}
		canonical, _ := Canonical(msg)
		r["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical))
		raw, _ = json.Marshal(r)
		return append(raw, '\n'), hash
	}
	warning.ev["type"], warning.ev["data"] = typ, data
	wraw, whash := sign(warning.rec)
	final, err := decodeRecord(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	final.ev["seq"], final.ev["run_seq"] = json.Number("3"), json.Number("2")
	final.ev["id"] = strings.Repeat("4", 32)
	final.ev["prev_hash"], final.ev["run_prev_hash"] = whash, whash
	final.ev["data"] = map[string]any{"head_run_seq": json.Number("1"), "head_hash": whash}
	fraw, fhash := sign(final.rec)
	files[name] = append(append(append(append([]byte(nil), lines[0]...), '\n'), wraw...), fraw...)
	epoch, err := decodeRecord(bytes.TrimSpace(files["keys/records.jsonl"]))
	if err != nil {
		t.Fatal(err)
	}
	var leaves [][32]byte
	for _, h := range []string{epoch.hash, first.hash, whash, fhash} {
		raw, _ := hex.DecodeString(h[7:])
		leaves = append(leaves, leafHash(raw))
	}
	left, right := nodeHash(leaves[0], leaves[1]), nodeHash(leaves[2], leaves[3])
	root := nodeHash(left, right)
	proofs := map[string]any{}
	for i := 0; i < 4; i++ {
		other := right
		if i >= 2 {
			other = left
		}
		proofs[fmt.Sprint(i)] = []any{base64.StdEncoding.EncodeToString(leaves[i^1][:]), base64.StdEncoding.EncodeToString(other[:])}
	}
	raw, _ := json.Marshal(map[string]any{"checkpoint": "checkpoints/4.note", "tree_size": 4, "inclusion": proofs})
	files["proofs/records.json"] = raw
	logSeed := sha256.Sum256([]byte("test log seed"))
	logPriv := ed25519.NewKeyFromSeed(logSeed[:])
	v, _ := ParseStrict(trust)
	pin, _ := ParseVKey(v.(map[string]any)["logs"].([]any)[0].(string))
	text := fmt.Sprintf("%s\n4\n%s\n", pin.Name, base64.StdEncoding.EncodeToString(root[:]))
	files["checkpoints/4.note"] = []byte(text + "\n— " + pin.Name + " " + base64.StdEncoding.EncodeToString(append(pin.ID[:], ed25519.Sign(logPriv, []byte(text))...)) + "\n")
	delete(files, "checkpoints/3.note")
	fixtureManifest(files)
	return fixtureZip(files), trust
}

func TestSignedV2WarningEvidenceRemainsVisible(t *testing.T) {
	commitment := "hmac-sha256:" + strings.Repeat("0", 64)
	for _, tc := range []struct {
		typ, check string
		data       map[string]any
	}{
		{"capture.gap", "gaps", map[string]any{"kind": "decided_not_completed", "reason": "missing result"}},
		{"capture.gap", "policy", map[string]any{"kind": "executed_against_policy", "reason": "call ran despite deny"}},
		{"trace.tamper", "gaps", map[string]any{"path": "transcript.jsonl", "before": map[string]any{}, "after": map[string]any{}, "kind": "edited"}},
		{"approval.binding_mismatch", "gaps", map[string]any{"approval_id": "approval", "tool_use_id": "call", "approved_commitment": commitment, "args_commitment": commitment}},
	} {
		t.Run(tc.typ+"/"+tc.check, func(t *testing.T) {
			bundle, trust := fixtureWithWarning(t, tc.typ, tc.data)
			r := VerifyBundle(bundle, trust)
			if r.ExitCode != 0 || r.Integrity != "VERIFIED" {
				t.Fatalf("signed warning bundle failed: %+v", r)
			}
			found := false
			for _, c := range r.Checks {
				if c.Check == tc.check && c.Status == "warn" {
					found = true
				}
			}
			if !found {
				t.Fatalf("signed warning was hidden: %+v", r)
			}
		})
	}
}

func TestSignedV1TamperingRemainsVisible(t *testing.T) {
	files, err := readV1Bundle(readGolden(t, "v1/demo-run.tkb"))
	if err != nil {
		t.Fatal(err)
	}
	records, err := parseV1Lines(files["records.jsonl"])
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("v1 tampering warning fixture"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	kid := v1Kid(pub)
	prev := strings.Repeat("0", 64)
	mutated := false
	var ledger bytes.Buffer
	for _, r := range records {
		ev := r["event"].(map[string]any)
		if !mutated && ev["type"] == "tool.call" {
			ev["type"] = "trace.tamper"
			ev["data"] = map[string]any{"path": "transcript.jsonl", "before": map[string]any{}, "after": map[string]any{}}
			mutated = true
		}
		ev["prev_hash"] = prev
		hash := v1Hash(ev)
		r["hash"], r["kid"] = hash, kid
		msg, _ := v1Canonical(map[string]any{"hash": hash, "prev_hash": prev, "seq": ev["seq"]})
		r["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
		raw, _ := json.Marshal(r)
		ledger.Write(raw)
		ledger.WriteByte('\n')
		prev = hash
	}
	if !mutated {
		t.Fatal("fixture has no tool call")
	}
	files["records.jsonl"] = ledger.Bytes()
	files["signer.pub"] = pub
	cp := map[string]any{"type": "tracekit.checkpoint.v1", "head_seq": json.Number(fmt.Sprint(len(records) - 1)), "head_hash": prev, "ts": "2026-10-09T12:00:00.000000Z", "kid": kid}
	msg, _ := v1Canonical(cp)
	cp["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	files["checkpoints.jsonl"], _ = json.Marshal(cp)
	manifest, err := parseFileObject(files, "manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	manifest["kid"] = kid
	listed := manifest["files"].(map[string]any)
	for name, raw := range files {
		if name != "manifest.json" {
			sum := sha256.Sum256(raw)
			listed[name] = hex.EncodeToString(sum[:])
		}
	}
	files["manifest.json"], _ = json.Marshal(manifest)
	r := VerifyV1(fixtureZip(files), pub, nil)
	if r.ExitCode != 0 {
		t.Fatalf("authenticated tamper report failed: %+v", r)
	}
	found := false
	for _, c := range r.Checks {
		if c.Check == "harness transcript unchanged" && c.Status == "warn" {
			found = true
		}
	}
	if !found {
		t.Fatalf("signed v1 tampering was hidden: %+v", r)
	}
}

func TestSemanticFailClosed(t *testing.T) {
	record := func(typ string, data map[string]any) validatedRecord {
		return validatedRecord{ev: map[string]any{"type": typ, "data": data}}
	}
	for _, r := range []validatedRecord{
		record("review", map[string]any{}), record("why.finding", map[string]any{}), record("incident.opened", map[string]any{}),
		record("approval", map[string]any{"decision": "approve", "approver_kind": "agent"}),
	} {
		t.Run(r.ev["type"].(string), func(t *testing.T) {
			err := checkSemantics(nil, []runEvidence{{records: []validatedRecord{r}}}, nil)
			if _, ok := err.(unsupportedEvidence); !ok {
				t.Fatalf("unsupported semantics accepted: %v", err)
			}
		})
	}
	for _, decision := range []string{"allow", "deny", "ask"} {
		err := checkSemantics(nil, []runEvidence{{records: []validatedRecord{record("policy.decision", map[string]any{"rule_ids": []any{"TK-CONSTRAINT"}, "decision": decision})}}}, nil)
		if err == nil {
			t.Fatalf("accepted %s constraint before constraint.added", decision)
		}
	}
	ext := []validatedRecord{record("ext", map[string]any{"name": "acme.note"}), {ev: map[string]any{"type": "tool.call", "data": map[string]any{}, "ext": map[string]any{"acme.note": 1.0}}}}
	if err := checkSemantics(nil, []runEvidence{{records: ext}}, nil); err != nil {
		t.Fatalf("the non-critical ext slot refused: %v", err)
	}
	if got := extWarnings(nil, []runEvidence{{records: ext}}); len(got) != 1 || got[0].Check != "not interpreted" || got[0].Status != "warn" {
		t.Fatalf("ext names not reported: %+v", got)
	}
	held := []validatedRecord{record("constraint.added", map[string]any{}), record("policy.decision", map[string]any{"rule_ids": []any{"TK-CONSTRAINT"}, "decision": "ask"})}
	if err := checkSemantics(nil, []runEvidence{{records: held}}, nil); err != nil {
		t.Fatal(err)
	}
	held[1].ev["data"].(map[string]any)["decision"] = "allow"
	if err := checkSemantics(nil, []runEvidence{{records: held}}, nil); err == nil {
		t.Fatal("constraint allowed rather than asked")
	}
}

// readKit reads a file of the upstream conformance kit (tests/kit).
func readKit(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "kit", filepath.FromSlash(name)))
	if os.IsNotExist(err) {
		t.Skip("upstream conformance kit unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The kit's vectors this verifier once refused: the non-critical ext slot (format-v2.md §9), a run-set of open runs
// only (§9), a tenant's signer run, which holds no run.registered (§3), and trust configs with empty pin lists or
// algorithm names it doesn't implement (§4, §10).
func TestKitVectors(t *testing.T) {
	for _, tc := range []struct {
		bundle, trust, integrity, warn string
		exit                           int
	}{
		{"ext.tkb", "trust.json", "VERIFIED", "not interpreted", 0},
		{"run-set-open-only.tkb", "trust.json", "VERIFIED", "", 0},
		{"signer-run.tkb", "trust.json", "VERIFIED TO HEAD 1 (open)", "", 0},
		{"every-type.tkb", "trust-empty-lists.json", "VERIFIED", "", 0},
		{"every-type.tkb", "trust-extra-alg.json", "VERIFIED", "", 0},
		{"every-type.tkb", "trust-other-alg.json", "FAILED", "", 1},
		{"no-registration.tkb", "trust.json", "FAILED", "", 1},
		{"registered-twice-in-chain.tkb", "trust.json", "FAILED", "", 1},
		{"signer-run-registered.tkb", "trust.json", "FAILED", "", 1},
		{"run-set-unbundled-registered-twice.tkb", "trust.json", "FAILED", "", 1},
		{"run-set-open-other-chain.tkb", "trust.json", "FAILED", "", 1},
		{"run-set-late-write.tkb", "trust-dev.json", "VERIFIED", "tenant-level gaps", 0},
		{"run-set-late-write-gap-only.tkb", "trust-dev.json", "VERIFIED", "tenant-level gaps", 0},
	} {
		t.Run(tc.bundle+" "+tc.trust, func(t *testing.T) {
			r := VerifyBundle(readKit(t, "vectors/"+tc.bundle), readKit(t, "vectors/"+tc.trust))
			warned := tc.warn == ""
			for _, c := range r.Checks {
				warned = warned || c.Check == tc.warn && c.Status == "warn"
			}
			if r.ExitCode != tc.exit || r.Integrity != tc.integrity || !warned {
				t.Fatalf("%+v", r)
			}
		})
	}
}

// A pin list that is not a list is a malformed trust config; an empty one pins nothing (format-v2.md §10).
func TestTrustPinLists(t *testing.T) {
	var trust map[string]any
	if err := json.Unmarshal(readKit(t, "vectors/trust.json"), &trust); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		value any
		want  string
	}{{map[string]any{}, "trust monitors is not a list"}, {[]any{}, ""}, {[]any{"x"}, "trust feature monitors is not supported"}} {
		trust["monitors"] = tc.value
		raw, _ := json.Marshal(trust)
		if _, _, _, _, err := loadTrust(raw); tc.want == "" && err != nil || tc.want != "" && (err == nil || err.Error() != tc.want) {
			t.Fatalf("monitors %v: %v", tc.value, err)
		}
	}
}

func readGolden(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden", filepath.FromSlash(name)))
	if os.IsNotExist(err) {
		t.Skip("upstream golden corpus unavailable")
	}
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAnchorSecurityMutations(t *testing.T) {
	bundle := readGolden(t, "v2/closed.tkb")
	trust := readGolden(t, "v2/trust-rekor.json")
	if r := VerifyBundle(bundle, trust); r.ExitCode != 0 {
		t.Fatalf("valid anchor failed: %+v", r)
	}
	files, err := ReadBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, component := range []string{"tsa/6.tsr", "rekor/6.json"} {
		// The fixture's tree size is discovered rather than assumed.
		prefix := strings.Split(component, "/")[0] + "/"
		for name := range files {
			if strings.HasPrefix(name, prefix) {
				component = name
				break
			}
		}
		t.Run(component, func(t *testing.T) {
			bad := copyFiles(files)
			raw := bad[component]
			if len(raw) == 0 {
				t.Fatal("missing anchor component")
			}
			raw[len(raw)-1] ^= 1
			bad[component] = raw
			fixtureManifest(bad)
			if r := VerifyBundle(fixtureZip(bad), trust); r.ExitCode == 0 || strings.HasPrefix(r.Integrity, "VERIFIED") {
				t.Fatalf("accepted corrupt anchor: %+v", r)
			}
		})
	}
	for _, mutation := range []string{"unpinned TSA", "wrong publisher", "expired shard", "bad inclusion", "bad checkpoint"} {
		t.Run(mutation, func(t *testing.T) {
			parsed, _ := ParseStrict(trust)
			pin := parsed.(map[string]any)["rekor"].(map[string]any)
			root := pin["trusted_root"].(map[string]any)
			bad := copyFiles(files)
			switch mutation {
			case "unpinned TSA":
				root["timestampAuthorities"] = []any{}
			case "wrong publisher":
				pin["publishing_key"] = base64.StdEncoding.EncodeToString([]byte("untrusted publishing key"))
			case "expired shard":
				logs := root["tlogs"].([]any)
				logs[0].(map[string]any)["publicKey"].(map[string]any)["validFor"] = map[string]any{"start": "2020-01-01T00:00:00Z", "end": "2020-01-02T00:00:00Z"}
			case "bad inclusion", "bad checkpoint":
				for name, raw := range bad {
					if !strings.HasPrefix(name, "rekor/") {
						continue
					}
					v, e := ParseStrict(raw)
					if e != nil {
						t.Fatal(e)
					}
					ip := v.(map[string]any)["inclusionProof"].(map[string]any)
					if mutation == "bad inclusion" {
						ip["rootHash"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
					} else {
						cp := ip["checkpoint"].(map[string]any)
						cp["envelope"] = strings.Replace(cp["envelope"].(string), "—", "-", 1)
					}
					bad[name], _ = json.Marshal(v)
				}
			}
			config, _ := json.Marshal(parsed)
			fixtureManifest(bad)
			r := VerifyBundle(fixtureZip(bad), config)
			if r.ExitCode == 0 || strings.HasPrefix(r.Integrity, "VERIFIED") {
				t.Fatalf("accepted %s: %+v", mutation, r)
			}
		})
	}
}

func TestAnchorUsesRenamedVerifiedCheckpointNote(t *testing.T) {
	bundle := readGolden(t, "v2/closed.tkb")
	trust := readGolden(t, "v2/trust-rekor.json")
	files, err := ReadBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := parseFileObject(files, "proofs/records.json")
	if err != nil {
		t.Fatal(err)
	}
	noteName := proofs["checkpoint"].(string)
	verifiedNote := append([]byte(nil), files[noteName]...)
	log, _, _, _, err := loadTrust(trust)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := VerifyCheckpoint(verifiedNote, log, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	renamedName := fmt.Sprintf("checkpoints/%d.note", cp.Size+1)
	files[renamedName] = verifiedNote
	proofs["checkpoint"] = renamedName
	files["proofs/records.json"], _ = json.Marshal(proofs)
	files[fmt.Sprintf("checkpoints/%d.note", cp.Size)] = []byte("foreign checkpoint note\n")
	fixtureManifest(files)
	r := VerifyBundle(fixtureZip(files), trust)
	if r.ExitCode != 0 {
		t.Fatalf("anchor did not use the verified renamed checkpoint note: %+v", r)
	}
}

func TestAnchorDigestBindsSelectedCheckpointBodyAndSignature(t *testing.T) {
	files, err := ReadBundle(readGolden(t, "v2/closed.tkb"))
	if err != nil {
		t.Fatal(err)
	}
	trust := readGolden(t, "v2/trust-rekor.json")
	log, _, _, _, err := loadTrust(trust)
	if err != nil {
		t.Fatal(err)
	}
	proofs, err := parseFileObject(files, "proofs/records.json")
	if err != nil {
		t.Fatal(err)
	}
	noteName := proofs["checkpoint"].(string)
	selectedNote := append([]byte(nil), files[noteName]...)
	cp, err := VerifyCheckpoint(selectedNote, log, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	canonicalPath := fmt.Sprintf("checkpoints/%d.note", cp.Size)
	canonicalNote, ok := files[canonicalPath]
	if !ok {
		t.Fatalf("missing legacy anchor note path %s", canonicalPath)
	}
	if _, err := verifyAnchor(files, trust, log, cp, canonicalNote); err != nil {
		t.Fatalf("legacy canonical-note anchor should verify: %v", err)
	}
	sections := bytes.SplitN(selectedNote, []byte("\n\n"), 2)
	header := bytes.Split(sections[0], []byte("\n"))
	if len(header) != 3 {
		t.Fatal("invalid selected checkpoint header")
	}
	changedRoot := append([]byte(nil), header[2]...)
	if changedRoot[0] == 'A' {
		changedRoot[0] = 'B'
	} else {
		changedRoot[0] = 'A'
	}
	selectedNote = bytes.Replace(selectedNote, header[2], changedRoot, 1)
	if _, err := verifyAnchor(files, trust, log, cp, selectedNote); err == nil || !strings.Contains(err.Error(), "timestamp") {
		t.Fatalf("foreign checkpoint body did not fail the bound timestamp digest: %v", err)
	}
}

func TestMalformedTrustAndEmptyEvidenceDoNotPanic(t *testing.T) {
	files, trust := bundleFixture(t)
	bundle := fixtureZip(files)
	for _, raw := range []string{`null`, `[]`, `{"logs":[]}`, `{"logs":[null],"algs":["ed25519"]}`, `{"logs":[],"witnesses":[null]}`} {
		if r := VerifyBundle(bundle, []byte(raw)); r.ExitCode == 0 {
			t.Fatalf("accepted malformed trust %s", raw)
		}
	}
	for name := range files {
		if strings.HasPrefix(name, "runs/") {
			files[name] = nil
		}
	}
	fixtureManifest(files)
	if r := VerifyBundle(fixtureZip(files), trust); r.ExitCode == 0 {
		t.Fatal("accepted empty run")
	}
}

func TestVerifierMinVersionUsesStrictDigitBounds(t *testing.T) {
	for _, version := range []string{"9999999999", "99999999999999999999"} {
		t.Run(version, func(t *testing.T) {
			files, trust := bundleFixture(t)
			manifest, err := parseFileObject(files, "manifest.json")
			if err != nil {
				t.Fatal(err)
			}
			manifest["verifier_min_version"] = version
			files["manifest.json"], _ = json.Marshal(manifest)
			r := VerifyBundle(fixtureZip(files), trust)
			if r.Integrity != "UNUSABLE BUNDLE" || r.Detail != "invalid manifest format or version" {
				t.Fatalf("accepted out-of-range version component: %+v", r)
			}
		})
	}
}

// A bundle may declare up to the newest version-table row this verifier implements: above it, it may use entries this
// verifier doesn't know, so it is UNVERIFIABLE, naming the tracekit that verifies it.
func TestVerifierMinVersionUpToTheFormatVersion(t *testing.T) {
	for version, verified := range map[string]bool{"1.0.0": true, formatVersion: true, "1.4.1": false, "1.5.2": false} {
		files, trust := bundleFixture(t)
		manifest, err := parseFileObject(files, "manifest.json")
		if err != nil {
			t.Fatal(err)
		}
		manifest["verifier_min_version"] = version
		files["manifest.json"], _ = json.Marshal(manifest)
		r := VerifyBundle(fixtureZip(files), trust)
		if verified && r.ExitCode != 0 || !verified && (r.ExitCode != 2 || r.Integrity != "UNVERIFIABLE (needs tracekit >= "+version+")") {
			t.Errorf("%s: %+v", version, r)
		}
	}
}

func TestV1SecurityMutations(t *testing.T) {
	bundle := readGolden(t, "v1/demo-run.tkb")
	key := readGolden(t, "v1/signer.pub")
	if r := VerifyV1(bundle, key, nil); r.ExitCode != 0 {
		t.Fatalf("valid v1 failed: %+v", r)
	}
	for _, pin := range [][]byte{[]byte(base64.StdEncoding.EncodeToString(key) + "\n"), []byte(v1Kid(key))} {
		if r := VerifyV1(bundle, pin, nil); r.ExitCode != 0 {
			t.Fatalf("valid alternate v1 key pin rejected: %+v", r)
		}
	}
	for _, mutation := range []string{"wrong key", "record signature", "checkpoint signature", "policy rule"} {
		t.Run(mutation, func(t *testing.T) {
			files, e := readV1Bundle(bundle)
			if e != nil {
				t.Fatal(e)
			}
			pin := append([]byte(nil), key...)
			if mutation == "wrong key" {
				pin[0] ^= 1
			} else if mutation == "policy rule" {
				for name, raw := range files {
					if strings.HasPrefix(name, "policies/") {
						files[name] = bytes.ReplaceAll(raw, []byte(`"id"`), []byte(`"not_id"`))
					}
				}
			} else {
				name := "records.jsonl"
				if mutation == "checkpoint signature" {
					name = "checkpoints.jsonl"
				}
				lines, e := parseV1Lines(files[name])
				if e != nil {
					t.Fatal(e)
				}
				if len(lines) == 0 {
					t.Fatal("empty mutation target")
				}
				lines[0]["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
				var raw bytes.Buffer
				for _, r := range lines {
					line, _ := json.Marshal(r)
					raw.Write(line)
					raw.WriteByte('\n')
				}
				files[name] = raw.Bytes()
			}
			// Update the unsigned manifest, ensuring cryptographic/policy checks must
			// reject the forged content even when ZIP checksums and file hashes agree.
			manifest, e := parseFileObject(files, "manifest.json")
			if e != nil {
				t.Fatal(e)
			}
			listed := manifest["files"].(map[string]any)
			for name, raw := range files {
				if name != "manifest.json" {
					sum := sha256.Sum256(raw)
					listed[name] = hex.EncodeToString(sum[:])
				}
			}
			files["manifest.json"], _ = json.Marshal(manifest)
			r := VerifyV1(fixtureZip(files), pin, nil)
			if r.ExitCode == 0 || strings.HasPrefix(r.Integrity, "VERIFIED") {
				t.Fatalf("accepted forged v1 evidence: %+v", r)
			}
		})
	}
}

// goldenTrust is tests/golden/v2/trust.json with `edit` applied.
func goldenTrust(t *testing.T, edit func(map[string]any)) []byte {
	t.Helper()
	var trust map[string]any
	if err := json.Unmarshal(readGolden(t, "v2/trust.json"), &trust); err != nil {
		t.Fatal(err)
	}
	edit(trust)
	raw, _ := json.Marshal(trust)
	return raw
}

// A failure names its record by the log seq, as the reference verifier does, never by its place in the run.
func TestFailuresNameRecordsByLogSeq(t *testing.T) {
	trust := readGolden(t, "negative/trust.json")
	for name, want := range map[string]string{
		"record-bad-signature.tkb": "seq 3: invalid Ed25519 record signature",
		"record-deleted.tkb":       "run_seq 2 (seq 7) does not continue the run",
	} {
		if r := VerifyBundle(readGolden(t, "negative/"+name), trust); r.ExitCode != 1 || r.Detail != want {
			t.Errorf("%s: %d %q, want 1 %q", name, r.ExitCode, r.Detail, want)
		}
	}
}

// A failure names the reference verifier's check it fails, so the two reports can be compared check by check.
func TestFailuresNameTheReferenceCheck(t *testing.T) {
	for name, check := range map[string]string{
		"negative/zip-traversal.tkb":           "bundle readable",
		"negative/manifest-newer-verifier.tkb": "bundle readable",
		"negative/json-record-too-deep.tkb":    "bundle structure",
		"negative/run-second-run.tkb":          "bundle structure",
		"negative/manifest-wrong-hash.tkb":     "manifest",
		"negative/extra-trust-file.tkb":        "manifest",
		"negative/checkpoint-body-edited.tkb":  "checkpoint",
		"negative/witness-none.tkb":            "witness quorum",
		"negative/keys-dropped.tkb":            "keys",
		"negative/record-bad-signature.tkb":    "signatures",
		"negative/record-deleted.tkb":          "run chain",
		"negative/record-truncated.tkb":        "inclusion",
		"negative/policy-misnamed.tkb":         "policy snapshot",
		"negative/run-set-float-bound.tkb":     "run-set",
		"parts/parts-gap.tkb":                  "run parts",
	} {
		trust := readGolden(t, filepath.Dir(name)+"/trust.json")
		r := VerifyBundle(readGolden(t, name), trust)
		if len(r.Checks) != 1 || r.Checks[0].Check != check || r.Checks[0].Status != "fail" || r.ExitCode == 0 {
			t.Errorf("%s: %+v, want one failed %q check", name, r, check)
		}
	}
	r := VerifyV1(readGolden(t, "v1/demo-run-tampered.tkb"), readGolden(t, "v1/signer.pub"), nil)
	if r.ExitCode != 1 || len(r.Checks) != 1 || r.Checks[0] != (VerificationCheck{"chain intact", "fail", "record seq 6: event hash mismatch"}) {
		t.Errorf("v1 tampered: %+v", r)
	}
	r = VerifyV1(readGolden(t, "v1/demo-run.tkb"), nil, nil)
	if r.ExitCode != 0 || len(r.Checks) != 1 || r.Checks[0].Check != "trust root" || r.Checks[0].Status != "warn" {
		t.Errorf("v1 without a key: %+v", r)
	}
}

// A log that rotates record keys and has no run-set from registry size 0 can't show a key.retire withheld from the
// bundle: a keys warning says so, as the reference's does. A log of one key has nothing to retire.
func TestUnprovenKeyRetirementsWarn(t *testing.T) {
	seed := sha256.Sum256([]byte("second record key"))
	spki, err := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		t.Fatal(err)
	}
	second := map[string]any{"kid": SHA256Hex(spki), "alg": "ed25519", "spki": base64.StdEncoding.EncodeToString(spki)}
	for _, tc := range []struct {
		extra []any
		warns bool
	}{{nil, false}, {[]any{second}, true}} {
		files, trust := bundleFixture(t, tc.extra...)
		r := VerifyBundle(fixtureZip(files), trust)
		warned := false
		for _, c := range r.Checks {
			warned = warned || c.Check == "keys" && c.Status == "warn"
		}
		if r.ExitCode != 0 || warned != tc.warns || !strings.HasSuffix(r.Assurance, "; key retirements not proven complete") {
			t.Errorf("%d key(s): %+v, want a keys warning %v", 1+len(tc.extra), r, tc.warns)
		}
	}
}

// The event schemas embedded here are the repository's, so a format change can't leave this verifier on the old one.
func TestEmbeddedSchemasAreTheRepositorys(t *testing.T) {
	for file, embedded := range map[string][]byte{"tracekit.event.v2.json": eventSchemaBytes, "tracekit.event.v1.json": v1SchemaBytes} {
		want, err := os.ReadFile(filepath.Join("..", "..", "tracekit", "schema", file))
		if os.IsNotExist(err) {
			t.Skip("upstream schemas not accessible in this workspace")
		}
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(embedded, want) {
			t.Errorf("the embedded copy of tracekit/schema/%s differs from it: copy the file again", file)
		}
	}
}

// A trust config that can't be used is said to be the trust file's problem (exit 2); a log key pinned as a witness
// is no trust config error: the checkpoint fails it (exit 1), as in the reference and the TypeScript verifier.
func TestTrustProblemsReadAsTheReferences(t *testing.T) {
	bundle := readGolden(t, "v2/closed.tkb")
	aliased := goldenTrust(t, func(trust map[string]any) {
		w := trust["witnesses"].([]any)[0].(map[string]any)
		k, _ := ParseVKey(w["vkey"].(string))
		trust["witnesses"] = append(trust["witnesses"].([]any), map[string]any{"vkey": fixtureVKey("alias.example.org/w", 4, k.Pub), "class": w["class"]})
	})
	r := VerifyBundle(bundle, aliased)
	if r.ExitCode != 2 || r.Integrity != TrustUnusable || !strings.HasPrefix(r.Detail, "trust config: one witness key under two names") {
		t.Fatalf("aliased witness: %+v", r)
	}
	logKey := goldenTrust(t, func(trust map[string]any) {
		trust["witnesses"] = []any{map[string]any{"vkey": trust["logs"].([]any)[0], "class": "customer"}}
	})
	r = VerifyBundle(bundle, logKey)
	if r.ExitCode != 1 || r.Integrity != "FAILED" || r.Detail != "pinned key tracekit.example.org/log/golden has the wrong signature type" {
		t.Fatalf("log key pinned as a witness: %+v", r)
	}
	notVKey := goldenTrust(t, func(trust map[string]any) { trust["logs"] = []any{"not a vkey"} })
	r = VerifyBundle(bundle, notVKey)
	if r.ExitCode != 2 || r.Integrity != TrustUnusable || r.Detail != `trust config: pinned key "not a vkey" is not a vkey: a vkey is name+id+key` {
		t.Fatalf("a log key that is not a vkey: %+v", r)
	}
}

// A quorum past any number of witnesses fits an int of 32 bits, and still fails the checkpoint.
func TestHugeWitnessQuorumIsClampedBeforeConversion(t *testing.T) {
	trust := []byte(strings.Replace(string(readGolden(t, "v2/trust.json")), `"witnesses_required": 1`, `"witnesses_required": 9007199254740991`, 1))
	_, _, quorum, _, err := loadTrust(trust)
	if err != nil || quorum != math.MaxInt32 {
		t.Fatalf("quorum %d, %v", quorum, err)
	}
	if r := VerifyBundle(readGolden(t, "v2/closed.tkb"), trust); r.ExitCode != 1 {
		t.Fatalf("a quorum no checkpoint meets: %+v", r)
	}
}

// An entry whose bytes no longer match its CRC-32 is a damaged bundle file, in those words (exit 2).
func TestDamagedEntryIsSaidPlainly(t *testing.T) {
	data := readGolden(t, "v2/closed.tkb")
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var name string
	for _, f := range z.File {
		if strings.HasPrefix(f.Name, "runs/") {
			name = f.Name
			at, _ := f.DataOffset()
			data[int(at)-30-len(name)+14] ^= 1 // the local header's CRC-32
		}
	}
	data[bytes.LastIndex(data, []byte(name))-46+16] ^= 1 // the central directory's: its name follows its 46-byte header
	r := VerifyBundle(data, readGolden(t, "v2/trust.json"))
	if r.ExitCode != 2 || r.Integrity != "UNUSABLE BUNDLE" || r.Detail != "the bundle file is damaged: "+name+" does not match its CRC-32 or size" {
		t.Fatalf("damaged entry: %+v", r)
	}
	// a file cut short, or with no manifest, is damaged too, as the Python and TypeScript verifiers say
	closed := readGolden(t, "v2/closed.tkb")
	for detail, bundle := range map[string][]byte{
		"the bundle file is damaged: not a zip file, or bytes after its end record": closed[:len(closed)/2],
		"the bundle file is damaged: no manifest.json":                              fixtureZip(map[string][]byte{"a": []byte("x")}),
	} {
		if r := VerifyBundle(bundle, readGolden(t, "v2/trust.json")); r.ExitCode != 2 || r.Integrity != "UNUSABLE BUNDLE" || r.Detail != detail {
			t.Fatalf("want %q: %+v", detail, r)
		}
	}
}
