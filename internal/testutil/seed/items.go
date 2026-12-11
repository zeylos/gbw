package seed

// Cipher types of the Bitwarden API.
const (
	TypeLogin      = 1
	TypeSecureNote = 2
	TypeCard       = 3
	TypeIdentity   = 4
	TypeSSHKey     = 5
)

// Custom field types.
const (
	FieldText    = 0
	FieldHidden  = 1
	FieldBoolean = 2
	FieldLinked  = 3
)

// URI match types. A nil match means the default.
const (
	MatchDomain     = 0
	MatchHost       = 1
	MatchStartsWith = 2
	MatchExact      = 3
	MatchRegex      = 4
	MatchNever      = 5
)

// Item is the plaintext of one cipher. It is the input of the seeder and a part of the result.
type Item struct {
	Type     int        `json:"type"`
	Name     string     `json:"name"`
	Notes    string     `json:"notes,omitempty"`
	Folder   string     `json:"folder,omitempty"`
	Org      string     `json:"org,omitempty"`
	Reprompt int        `json:"reprompt,omitempty"`
	ItemKey  bool       `json:"itemKey,omitempty"`
	Deleted  bool       `json:"deleted,omitempty"`
	Login    *Login     `json:"login,omitempty"`
	Card     *Card      `json:"card,omitempty"`
	Identity *Identity  `json:"identity,omitempty"`
	SSHKey   *SSHKey    `json:"sshKey,omitempty"`
	Fields   []Field    `json:"fields,omitempty"`
	History  []Password `json:"passwordHistory,omitempty"`
}

type Login struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	TOTP     string `json:"totp,omitempty"`
	URIs     []URI  `json:"uris,omitempty"`
}

type URI struct {
	URI   string `json:"uri"`
	Match *int   `json:"match"`
}

type Card struct {
	CardholderName string `json:"cardholderName"`
	Brand          string `json:"brand"`
	Number         string `json:"number"`
	ExpMonth       string `json:"expMonth"`
	ExpYear        string `json:"expYear"`
	Code           string `json:"code"`
}

type Identity struct {
	Title          string `json:"title"`
	FirstName      string `json:"firstName"`
	MiddleName     string `json:"middleName"`
	LastName       string `json:"lastName"`
	Address1       string `json:"address1"`
	Address2       string `json:"address2"`
	Address3       string `json:"address3"`
	City           string `json:"city"`
	State          string `json:"state"`
	PostalCode     string `json:"postalCode"`
	Country        string `json:"country"`
	Company        string `json:"company"`
	Email          string `json:"email"`
	Phone          string `json:"phone"`
	SSN            string `json:"ssn"`
	Username       string `json:"username"`
	PassportNumber string `json:"passportNumber"`
	LicenseNumber  string `json:"licenseNumber"`
}

type SSHKey struct {
	PrivateKey     string `json:"privateKey"`
	PublicKey      string `json:"publicKey"`
	KeyFingerprint string `json:"keyFingerprint"`
}

// Field is a custom field. A linked field has no value, only a LinkedID.
type Field struct {
	Type     int    `json:"type"`
	Name     string `json:"name"`
	Value    string `json:"value,omitempty"`
	LinkedID int    `json:"linkedId,omitempty"`
}

type Password struct {
	Password     string `json:"password"`
	LastUsedDate string `json:"lastUsedDate"`
}

func ptr[T any](v T) *T { return &v }
