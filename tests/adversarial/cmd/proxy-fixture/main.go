// Command proxy-fixture is a minimal signable dev.semel.proxy client used in
// adversarial and hardware-quote verification tests to request tier1b_lease quotes
// from SemelNotary over the native platform IPC transport.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/luke-moss-dev/semel/pkg/notaryipc"
)

func main() {
	var nonceB64 string
	var purpose string
	var specHash string
	var pcrList string

	flag.StringVar(&nonceB64, "nonce-b64", "", "RFC 4648 padded Base64 freshness nonce (16-64 raw bytes)")
	flag.StringVar(&purpose, "purpose", notaryipc.QuotePurposeTier1BLease, "Quote purpose (tier1b_lease or device_enrollment)")
	flag.StringVar(&specHash, "spec-hash", "", "Canonical CI spec hash (required for tier1b_lease)")
	flag.StringVar(&pcrList, "pcrs", "", "Comma-separated Linux TPM SHA-256 PCR indices (optional)")
	flag.Parse()

	var pcrs []int
	if strings.TrimSpace(pcrList) != "" {
		for _, tok := range strings.Split(pcrList, ",") {
			idx, err := strconv.Atoi(strings.TrimSpace(tok))
			if err != nil {
				writeErrAndExit("SEMEL_NOTARY_INVALID_REQUEST", fmt.Sprintf("invalid PCR index %q: %v", tok, err), false)
			}
			pcrs = append(pcrs, idx)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), notaryipc.DefaultRPCTimeout)
	defer cancel()

	client := notaryipc.NewDefaultClient()
	res, err := client.SignHardwareQuote(ctx, notaryipc.SignHardwareQuoteParams{
		NonceB64:     nonceB64,
		Purpose:      purpose,
		CISpecHash:   specHash,
		PCRSelection: pcrs,
	})
	if err != nil {
		var rpcErr *notaryipc.RPCError
		if errors.As(err, &rpcErr) && rpcErr != nil {
			writeErrAndExit(rpcErr.Code, rpcErr.Message, rpcErr.FallbackAllowed)
		}
		writeErrAndExit(notaryipc.CodeUnreachable, err.Error(), true)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(res); err != nil {
		writeErrAndExit(notaryipc.CodeInvalidRequest, err.Error(), false)
	}
}

func writeErrAndExit(code, message string, fallbackAllowed bool) {
	enc := json.NewEncoder(os.Stderr)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(map[string]any{
		"code":             code,
		"message":          message,
		"fallback_allowed": fallbackAllowed,
	})
	os.Exit(2)
}
