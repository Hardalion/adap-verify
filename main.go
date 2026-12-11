// adap-verify checks an adap.receipt_chain offline.
// Standard library only: no modules, no network, no Hardalion service.
//
// Chain step matches packages/audit-verify proof-pack.ts:
//
//	hash = sha256(prevHash + ":" + payloadHash), genesis = 64 zero hex chars.
//
// Each receipt is an Authorization Receipt v1. The Ed25519 message is the
// canonical JSON of the receipt with the signature field removed. The content
// hash is sha256 of that same JSON with integrity.contentHash set to "".
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

type outcome struct {
	ok       bool
	receipts int
	index    int
	reason   string
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 || has(args, "-h") || has(args, "--help") {
		usage()
	}
	keyArg, rest := take(args, "--public-key")
	if keyArg == "" {
		keyArg, rest = take(rest, "--pubkey")
	}
	file := ""
	for _, arg := range rest {
		if strings.HasPrefix(arg, "-") {
			usage()
		}
		if file != "" {
			usage()
		}
		file = arg
	}
	if file == "" || keyArg == "" {
		usage()
	}

	raw, err := os.ReadFile(file)
	if err != nil {
		fail(2, err.Error())
	}
	pub, err := readPublicKey(keyArg)
	if err != nil {
		fail(2, err.Error())
	}
	result := verifyBytes(raw, pub)
	if result.ok {
		fmt.Printf("VERIFIED (%d receipts, chain+Ed25519 intact)\n", result.receipts)
		os.Exit(0)
	}
	fmt.Fprintf(os.Stderr, "TAMPER_DETECTED index=%d reason=%s\n", result.index, result.reason)
	os.Exit(1)
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage:
  adap-verify <receipt-chain.json> --public-key <issuer-public-key.txt|64-hex>

The public key is the trust anchor. A key inside the JSON file is not used.
Exit 0 = chain and every receipt signature verify. Exit 1 = tamper. Exit 2 = usage.
`)
	os.Exit(2)
}

func fail(code int, message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(code)
}

func has(args []string, name string) bool {
	for _, arg := range args {
		if arg == name {
			return true
		}
	}
	return false
}

func take(args []string, name string) (string, []string) {
	for i, arg := range args {
		if arg != name {
			continue
		}
		if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
			usage()
		}
		rest := append([]string{}, args[:i]...)
		rest = append(rest, args[i+2:]...)
		return args[i+1], rest
	}
	return "", args
}

func readPublicKey(arg string) (string, error) {
	text := strings.TrimSpace(arg)
	if info, err := os.Stat(arg); err == nil && !info.IsDir() {
		body, err := os.ReadFile(arg)
		if err != nil {
			return "", err
		}
		text = string(body)
	}
	text = strings.TrimPrefix(strings.TrimSpace(text), "0x")
	text = strings.ToLower(text)
	if len(text) != 64 {
		return "", fmt.Errorf("public key must be 32 bytes hex")
	}
	if _, err := hex.DecodeString(text); err != nil {
		return "", fmt.Errorf("public key must be 32 bytes hex")
	}
	return text, nil
}

func verifyBytes(raw []byte, publicKeyHex string) outcome {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return outcome{reason: "invalid_json"}
	}
	kind, _ := doc["kind"].(string)
	if kind != "adap.receipt_chain" {
		return outcome{reason: "kind"}
	}
	links, ok := doc["links"].([]any)
	if !ok || len(links) == 0 {
		return outcome{reason: "empty_chain"}
	}
	pub, err := hex.DecodeString(publicKeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return outcome{reason: "public_key"}
	}
	expectKeyID := issuerKeyID(pub)
	prev := genesis
	for i, item := range links {
		link, ok := item.(map[string]any)
		if !ok {
			return outcome{index: i, reason: "link_shape"}
		}
		receipt, ok := link["receipt"].(map[string]any)
		if !ok {
			return outcome{index: i, reason: "missing_receipt"}
		}
		payloadHash, _ := link["payloadHash"].(string)
		prevHash, _ := link["prevHash"].(string)
		hash, _ := link["hash"].(string)
		linkID, _ := link["receiptId"].(string)
		receiptID, _ := receipt["receiptId"].(string)
		if linkID == "" || linkID != receiptID {
			return outcome{index: i, reason: "receipt_id"}
		}
		keyID, _ := receipt["issuerKeyId"].(string)
		if keyID != expectKeyID {
			return outcome{index: i, reason: "issuer_key_mismatch"}
		}
		integrity, _ := receipt["integrity"].(map[string]any)
		contentHash, _ := integrity["contentHash"].(string)
		if contentHash == "" || contentHash != payloadHash {
			return outcome{index: i, reason: "payload_hash"}
		}
		if prevHash != prev {
			return outcome{index: i, reason: "prevHash_mismatch"}
		}
		if embedded, ok := integrity["prevReceiptHash"].(string); ok && embedded != prevHash {
			return outcome{index: i, reason: "prevReceiptHash_mismatch"}
		}
		expectedContent, err := contentHashOf(receipt)
		if err != nil || expectedContent != contentHash {
			return outcome{index: i, reason: "content_hash"}
		}
		signed, err := signedMessage(receipt)
		if err != nil {
			return outcome{index: i, reason: "canonical"}
		}
		sigHex, _ := receipt["signature"].(string)
		sig, err := hex.DecodeString(strings.ToLower(sigHex))
		if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pub), []byte(signed), sig) {
			return outcome{index: i, reason: "signature_invalid"}
		}
		sum := sha256.Sum256([]byte(prev + ":" + payloadHash))
		expectHash := hex.EncodeToString(sum[:])
		if hash != expectHash {
			return outcome{index: i, reason: "hash_mismatch"}
		}
		prev = hash
	}
	return outcome{ok: true, receipts: len(links)}
}

func issuerKeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:])[:16]
}

func contentHashOf(receipt map[string]any) (string, error) {
	body := cloneMap(receipt)
	delete(body, "signature")
	integrity, _ := body["integrity"].(map[string]any)
	if integrity == nil {
		return "", fmt.Errorf("integrity")
	}
	integrity["contentHash"] = ""
	body["integrity"] = integrity
	text, err := canonical(body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:]), nil
}

func signedMessage(receipt map[string]any) (string, error) {
	body := cloneMap(receipt)
	delete(body, "signature")
	return canonical(body)
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = cloneValue(value)
	}
	return out
}

func cloneValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return cloneMap(typed)
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = cloneValue(item)
		}
		return out
	default:
		return typed
	}
}

func canonical(value any) (string, error) {
	switch typed := value.(type) {
	case nil:
		return "null", nil
	case bool:
		if typed {
			return "true", nil
		}
		return "false", nil
	case string:
		return jsonString(typed)
	case json.Number:
		return canonicalNumber(typed)
	case []any:
		parts := make([]string, len(typed))
		for i, item := range typed {
			part, err := canonical(item)
			if err != nil {
				return "", err
			}
			parts[i] = part
		}
		return "[" + strings.Join(parts, ",") + "]", nil
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return compareUTF16(keys[i], keys[j]) < 0 })
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			item := typed[key]
			if item == nil {
				encoded, err := canonical(nil)
				if err != nil {
					return "", err
				}
				name, err := jsonString(key)
				if err != nil {
					return "", err
				}
				parts = append(parts, name+":"+encoded)
				continue
			}
			encoded, err := canonical(item)
			if err != nil {
				return "", err
			}
			name, err := jsonString(key)
			if err != nil {
				return "", err
			}
			parts = append(parts, name+":"+encoded)
		}
		return "{" + strings.Join(parts, ",") + "}", nil
	default:
		return "", fmt.Errorf("unsupported JSON value")
	}
}

// canonicalNumber matches JSON.stringify: 10000.0 and 1e4 are "10000", -0 is "0".
func canonicalNumber(n json.Number) (string, error) {
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("non-finite number")
	}
	if f == 0 {
		return "0", nil
	}
	encoded, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// jsonString matches JSON.stringify. Markup and U+2028/U+2029 stay raw. Controls use short escapes.
func jsonString(value string) (string, error) {
	var buf strings.Builder
	buf.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return buf.String(), nil
}

// compareUTF16 matches JavaScript's default string sort (UTF-16 code units).
func compareUTF16(left, right string) int {
	a := utf16.Encode([]rune(left))
	b := utf16.Encode([]rune(right))
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	default:
		return 0
	}
}
