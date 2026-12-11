package softauthn

// AddResidentCredential stores a discoverable credential for rpID. Alg 0 selects the first configured algorithm.
// With hmacSecret the credential has the two hmac-secret secrets.
func (k *Key) AddResidentCredential(rpID string, alg int, user User, hmacSecret bool) *Credential {
	c := k.AddCredential(rpID, alg)
	k.mu.Lock()
	defer k.mu.Unlock()
	c.Resident, c.User = true, user
	if hmacSecret {
		c.initSecrets()
	}
	return c
}

// ClientPINCalls returns the number of authenticatorClientPIN requests.
func (k *Key) ClientPINCalls() int { return k.RequestsOf("clientPIN") }

// ClientPINSubcommands returns the subcommands of the authenticatorClientPIN requests, in order.
func (k *Key) ClientPINSubcommands() []byte {
	var out []byte
	for _, r := range k.Requests() {
		if r.Kind == "clientPIN" {
			out = append(out, r.SubCommand)
		}
	}
	return out
}
