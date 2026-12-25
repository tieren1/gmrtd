package cms

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/gmrtd/gmrtd/cryptoutils"
	"github.com/gmrtd/gmrtd/utils"
)

func TestCscaCertPoolByCountry(t *testing.T) {
	certPool, err := DefaultMasterList()
	if err != nil {
		t.Errorf("CscaCertPool error: %s", err)
	}
	if certPool == nil {
		t.Errorf("missing certPool")
		return
	}

	sgCerts := certPool.ByIssuerCountry("SG")
	if len(sgCerts) < 1 {
		t.Errorf("expected some certs for SG")
	}
}

func TestCscaCertPool(t *testing.T) {

	certPool, err := DefaultMasterList()
	if err != nil {
		t.Errorf("CscaCertPool error: %s", err)
	}
	if certPool == nil {
		t.Errorf("missing certPool")
		return
	}

	var certificates []Certificate = certPool.All()

	// for each cert in the master list
	// NB no need to recursively verify up the cert chain as we're verifying
	//    each and every certificate in the master-list
	for i := 0; i < len(certificates); i++ {
		cert := certificates[i]

		ski, err := cert.TbsCertificate.Extensions.SubjectKeyIdentifier()
		if err != nil {
			t.Fatalf("Unexpected error: %s", err)
		}

		// NB 'aki' is missing for some certs
		// - this typically indicates that it is a self-signed cert
		aki, err := cert.TbsCertificate.Extensions.AuthorityKeyIdentifier()
		if err != nil {
			t.Fatalf("Unexpected error: %s", err)
		}

		{
			digestAlg, err := cert.SignatureAlgorithm.DetermineDigestAlgFromSigAlg()
			if err != nil {
				t.Errorf("(DetermineDigestAlg) unexpected error: %s", err)
			}

			digest, err := cryptoutils.CryptoHashByOid(*digestAlg, cert.TbsCertificate.Raw)
			if err != nil {
				t.Errorf("(CryptoHashByOid) unexpected error: %s", err)
			}

			// a certificate without an 'aki' is only self-signed if it is also self-issued (issuer == subject)
			// NB some older link certs (e.g. Latvia 004->005, Estonia 2016->2019) omit the 'aki', even though
			//    they're signed by the country's previous CSCA key, so must NOT be checked against their own key
			isSelfIssued := bytes.Equal(cert.TbsCertificate.Issuer.FullBytes, cert.TbsCertificate.Subject.FullBytes)
			isSelfSignedCert := aki == nil && isSelfIssued

			if isSelfSignedCert {
				err := VerifySignature(cert.TbsCertificate.SubjectPublicKeyInfo.FullBytes, *digestAlg, digest, cert.SignatureAlgorithm.Algorithm, cert.SignatureValue.Bytes)
				if err != nil {
					t.Errorf("error verifying signature (self-signed): %s", err)
				}
			} else {
				var parentCerts []Certificate
				var akiBytes []byte

				if aki != nil {
					akiBytes = aki.KeyIdentifier
					parentCerts = certPool.BySKI(akiBytes)
				} else {
					// no 'aki', so locate the parent(s) by name
					parentCerts = certsBySubject(certificates, cert.TbsCertificate.Issuer.FullBytes)
				}

				// TODO - should check how many of these are link certs where the original parent is no longer present
				//			- maybe we should ignore link certs... especially for populating the cert pool also

				/*
				* Note: we have some certificates that reference a parent (aki) which is not found in
				*       the master-list. For these, we whitelist the 'ski' and skip signature verification
				 */
				if len(parentCerts) < 1 {
					if bytes.Equal(*ski, utils.HexToBytes("f5a8f9b1e7a992a0865408db2a471c04a215f4d7")) ||
						bytes.Equal(*ski, utils.HexToBytes("6c17211c20901464d3beb833aa83c538c2a757be")) ||
						bytes.Equal(*ski, utils.HexToBytes("1fe1572e9b35121363a50fee3e2ce2c1d187a8dd")) ||
						bytes.Equal(*ski, utils.HexToBytes("3f38d115cbf5b2016609c464fb6375d812f15acd")) ||
						bytes.Equal(*ski, utils.HexToBytes("2b0f99a34be9d5ae00933a7868cbcd21a6cf47e5")) ||
						bytes.Equal(*ski, utils.HexToBytes("cd3cc520b508a44e6d518dff33fa36cbde108be2")) ||
						bytes.Equal(*ski, utils.HexToBytes("a12ae326fc2b0d76a85c8b4711b9c1c22061c919")) ||
						bytes.Equal(*ski, utils.HexToBytes("9ee0bfdee2d3d4fced1b3928f54aa7b3265dfaf9")) ||
						bytes.Equal(*ski, utils.HexToBytes("db04dae635a2cbecd63f8d60c2060efd5df719e3")) ||
						bytes.Equal(*ski, utils.HexToBytes("76ecb9957793744901c6e392f55327426fa10b50")) ||
						bytes.Equal(*ski, utils.HexToBytes("da62498e35cabec861a39d459fa8a5bd037b729c")) ||
						bytes.Equal(*ski, utils.HexToBytes("91fb674b8082ff4d540c9ab3234b7f0ec85debe3")) ||
						// Latvia 004->005 link cert: the parent (004) was dropped from the master-lists in 2026,
						// but the signature is verified in TestCscaLinkCertsWithoutAKI
						bytes.Equal(*ski, utils.HexToBytes("8f7faa0b418d162b202a71fd631acdbd965ff5e8")) {
						continue
					}
				}

				if len(parentCerts) < 1 {
					t.Errorf("0 parent certs - whitelist may need to be updated!")
				}

				valid := verifySignatureAgainstCerts(parentCerts, *digestAlg, digest, cert.SignatureAlgorithm.Algorithm, cert.SignatureValue.Bytes)
				if !valid {
					t.Errorf("error verifying signature (!self-signed): idx:%1d cnt(parentCerts):%1d, ski:%x, aki:%x", i, len(parentCerts), *ski, akiBytes)
				}
			}
		}
	}
}

// certsBySubject returns the certificates whose (DER encoded) subject matches the specified name.
func certsBySubject(certs []Certificate, subject []byte) []Certificate {
	var out []Certificate

	for i := range certs {
		if bytes.Equal(certs[i].TbsCertificate.Subject.FullBytes, subject) {
			out = append(out, certs[i])
		}
	}

	return out
}

// Some older link certs omit the 'aki', so look like self-signed certs unless the issuer/subject are compared.
// Confirm that they're signed by the previous CSCA key of the country, and NOT by their own key.
// NB uses an older master-list, as the Latvian parent (004) is missing from the current lists.
func TestCscaLinkCertsWithoutAKI(t *testing.T) {
	masterList, err := os.ReadFile("master_list/DE_ML_2026-01-08-12-20-54.ml")
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	certPool, err := CreateCertPoolFromSignedData(masterList, de_masterListRootCA)
	if err != nil {
		t.Fatalf("Unexpected error: %s", err)
	}

	certs := certPool.All()

	testCases := []struct {
		name          string
		ski           []byte
		parentSki     []byte
		parentMissing bool
	}{
		{
			name: "Latvia 003->004",
			ski:  utils.HexToBytes("7bbfa1cda753d6abc3e5fe6eafd7b74abef6af08"),
			// parent (003) is not present in any of our master-lists, so the signature cannot be verified
			// NB cert matches the '003-to-004' link cert published by Latvia (SHA-1: 1ca9409951389456dfd639bd6ceb65f1800697a5)
			//    see https://www.pmlp.gov.lv/en/latvian-csca
			parentMissing: true,
		},
		{
			name:      "Latvia 004->005",
			ski:       utils.HexToBytes("8f7faa0b418d162b202a71fd631acdbd965ff5e8"),
			parentSki: utils.HexToBytes("7bbfa1cda753d6abc3e5fe6eafd7b74abef6af08"),
		},
		{
			name:      "Estonia 2016->2019",
			ski:       utils.HexToBytes("a97a0fc4047c7561bcb7e59935fe7aac7eebab22"),
			parentSki: utils.HexToBytes("eea07e9416c31f3f805d4aea2dea7c2a946d92c3"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var link *Certificate

			// NB the self-signed cert, for the same key, has the same 'ski'
			skiCerts := certPool.BySKI(tc.ski)
			for i := range skiCerts {
				tbs := &skiCerts[i].TbsCertificate
				if !bytes.Equal(tbs.Issuer.FullBytes, tbs.Subject.FullBytes) {
					link = &skiCerts[i]
				}
			}
			if link == nil {
				t.Fatal("link cert not found")
			}

			aki, err := link.TbsCertificate.Extensions.AuthorityKeyIdentifier()
			if err != nil {
				t.Fatalf("Unexpected error: %s", err)
			}
			if aki != nil {
				t.Fatal("link cert was expected to have no 'aki'")
			}

			digestAlg, err := link.SignatureAlgorithm.DetermineDigestAlgFromSigAlg()
			if err != nil {
				t.Fatalf("Unexpected error: %s", err)
			}
			digest, err := cryptoutils.CryptoHashByOid(*digestAlg, link.TbsCertificate.Raw)
			if err != nil {
				t.Fatalf("Unexpected error: %s", err)
			}

			verifiedBy := func(parents []Certificate) bool {
				return verifySignatureAgainstCerts(parents, *digestAlg, digest, link.SignatureAlgorithm.Algorithm, link.SignatureValue.Bytes)
			}

			if verifiedBy([]Certificate{*link}) {
				t.Error("link cert must not verify against its own key")
			}

			parents := certsBySubject(certs, link.TbsCertificate.Issuer.FullBytes)
			if tc.parentMissing {
				if len(parents) != 0 {
					t.Errorf("parent is now available (cnt:%d), so the signature should be verified", len(parents))
				}
				return
			}

			parentFound := false
			for i := range parents {
				ski, err := parents[i].TbsCertificate.Extensions.SubjectKeyIdentifier()
				if err != nil {
					t.Fatalf("Unexpected error: %s", err)
				}
				parentFound = parentFound || bytes.Equal(*ski, tc.parentSki)
			}
			if !parentFound {
				t.Errorf("expected parent not found (ski:%x)", tc.parentSki)
			}
			if !verifiedBy(parents) {
				t.Error("link cert signature should verify against the previous CSCA key")
			}
		})
	}
}

func verifySignatureAgainstCerts(parentCerts []Certificate, digestAlg asn1.ObjectIdentifier, digest []byte, signatureAlg asn1.ObjectIdentifier, signature []byte) bool {
	// NB we keep processing untl we find a valid parent certificate
	for i := 0; i < len(parentCerts); i++ {
		parentCert := &(parentCerts[i])

		err := VerifySignature(parentCert.TbsCertificate.SubjectPublicKeyInfo.FullBytes, digestAlg, digest, signatureAlg, signature)
		if err == nil {
			return true
		}

		// NB ignore error
	}

	return false
}

func TestDefaultMasterListGermanError(t *testing.T) {
	origGerman := germanMasterListFn
	origDutch := dutchMasterListFn
	origID := indonesian2010SeriesCertsFn
	defer func() {
		germanMasterListFn = origGerman
		dutchMasterListFn = origDutch
		indonesian2010SeriesCertsFn = origID
	}()

	wantErr := errors.New("german boom")

	germanMasterListFn = func() (*SignedDataCertPool, error) {
		return nil, wantErr
	}
	dutchMasterListFn = func() (*SignedDataCertPool, error) {
		t.Fatal("dutchMasterListFn should not be called after german failure")
		return nil, nil
	}
	indonesian2010SeriesCertsFn = func() (*GenericCertPool, error) {
		t.Fatal("indonesian2010SeriesCertsFn should not be called after german failure")
		return nil, nil
	}

	got, err := DefaultMasterList()
	if got != nil {
		t.Fatalf("expected nil result, got %#v", got)
	}
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected wrapped error %v, got %v", wantErr, err)
	}
	if !strings.Contains(err.Error(), "[DefaultMasterList] germanMasterListFn error") {
		t.Fatalf("expected context in error, got %q", err.Error())
	}
}

func TestDefaultMasterListDutchError(t *testing.T) {
	origGerman := germanMasterListFn
	origDutch := dutchMasterListFn
	origID := indonesian2010SeriesCertsFn
	defer func() {
		germanMasterListFn = origGerman
		dutchMasterListFn = origDutch
		indonesian2010SeriesCertsFn = origID
	}()

	wantErr := errors.New("dutch boom")
	germanCalled := false

	germanMasterListFn = func() (*SignedDataCertPool, error) {
		germanCalled = true
		return &SignedDataCertPool{}, nil
	}
	dutchMasterListFn = func() (*SignedDataCertPool, error) {
		return nil, wantErr
	}
	indonesian2010SeriesCertsFn = func() (*GenericCertPool, error) {
		t.Fatal("indonesian2010SeriesCertsFn should not be called after dutch failure")
		return nil, nil
	}

	got, err := DefaultMasterList()
	if !germanCalled {
		t.Fatal("expected germanMasterListFn to be called")
	}
	if got != nil {
		t.Fatalf("expected nil result, got %#v", got)
	}
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected wrapped error %v, got %v", wantErr, err)
	}
	if !strings.Contains(err.Error(), "[DefaultMasterList] dutchMasterListFn error") {
		t.Fatalf("expected context in error, got %q", err.Error())
	}
}

func TestDefaultMasterListIndonesianError(t *testing.T) {
	origGerman := germanMasterListFn
	origDutch := dutchMasterListFn
	origID := indonesian2010SeriesCertsFn
	defer func() {
		germanMasterListFn = origGerman
		dutchMasterListFn = origDutch
		indonesian2010SeriesCertsFn = origID
	}()

	wantErr := errors.New("indonesian boom")
	germanCalled := false
	dutchCalled := false

	germanMasterListFn = func() (*SignedDataCertPool, error) {
		germanCalled = true
		return &SignedDataCertPool{}, nil
	}
	dutchMasterListFn = func() (*SignedDataCertPool, error) {
		dutchCalled = true
		return &SignedDataCertPool{}, nil
	}
	indonesian2010SeriesCertsFn = func() (*GenericCertPool, error) {
		return nil, wantErr
	}

	got, err := DefaultMasterList()
	if !germanCalled {
		t.Fatal("expected germanMasterListFn to be called")
	}
	if !dutchCalled {
		t.Fatal("expected dutchMasterListFn to be called")
	}
	if got != nil {
		t.Fatalf("expected nil result, got %#v", got)
	}
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected wrapped error %v, got %v", wantErr, err)
	}
	if !strings.Contains(err.Error(), "[DefaultMasterList] indonesian2010SeriesCertsFn error") {
		t.Fatalf("expected context in error, got %q", err.Error())
	}
}

func TestGermanMasterListError(t *testing.T) {
	orig := createCertPoolFromSignedDataFn
	defer func() {
		createCertPoolFromSignedDataFn = orig
	}()

	wantErr := errors.New("parse failure")

	createCertPoolFromSignedDataFn = func(data, rootCA []byte) (*SignedDataCertPool, error) {
		if string(data) != string(de_masterList) {
			t.Fatal("expected GermanMasterList to pass de_masterList")
		}
		if string(rootCA) != string(de_masterListRootCA) {
			t.Fatal("expected GermanMasterList to pass de_masterListRootCA")
		}
		return nil, wantErr
	}

	got, err := GermanMasterList()
	if got != nil {
		t.Fatalf("expected nil result, got %#v", got)
	}
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected wrapped error %v, got %v", wantErr, err)
	}
}

func TestDutchMasterListError(t *testing.T) {
	orig := createCertPoolFromSignedDataFn
	defer func() {
		createCertPoolFromSignedDataFn = orig
	}()

	wantErr := errors.New("parse failure")

	createCertPoolFromSignedDataFn = func(data, rootCA []byte) (*SignedDataCertPool, error) {
		if string(data) != string(nl_masterList) {
			t.Fatal("expected DutchMasterList to pass nl_masterList")
		}
		if string(rootCA) != string(nl_masterListRootCA) {
			t.Fatal("expected DutchMasterList to pass nl_masterListRootCA")
		}
		return nil, wantErr
	}

	got, err := DutchMasterList()
	if got != nil {
		t.Fatalf("expected nil result, got %#v", got)
	}
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected wrapped error %v, got %v", wantErr, err)
	}
}

func TestGenericCertPoolFromCertsFirstCertInvalid(t *testing.T) {
	got, err := genericCertPoolFromCerts([][]byte{
		[]byte("not-a-cert"),
	})

	if got != nil {
		t.Fatalf("expected nil result, got %#v", got)
	}
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "[genericCertPoolFromCerts] certPool.Add(i:0) error") {
		t.Fatalf("expected index/context in error, got %q", err.Error())
	}
}

func TestGenericCertPoolFromCertsSecondCertInvalid(t *testing.T) {
	got, err := genericCertPoolFromCerts([][]byte{
		id_2010series_2010,
		[]byte("not-a-cert"),
	})

	if got != nil {
		t.Fatalf("expected nil result, got %#v", got)
	}
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "[genericCertPoolFromCerts] certPool.Add(i:1) error") {
		t.Fatalf("expected index/context in error, got %q", err.Error())
	}
}
