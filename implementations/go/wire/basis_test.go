package wire

import (
	_ "embed"
	"encoding/json/v2"
	"testing"
)

//go:embed testdata/basis.json
var basisVectors []byte

func TestBasisVectors(t *testing.T) {
	var document struct {
		Vectors []struct {
			ID    string `json:"id"`
			Input struct {
				Offer Offer  `json:"offer"`
				Rail  *Tuple `json:"rail"`
			} `json:"input"`
			Basis string `json:"basis"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(basisVectors, &document); err != nil {
		t.Fatal(err)
	}
	if len(document.Vectors) != 2 {
		t.Fatalf("got %d basis vectors", len(document.Vectors))
	}
	for _, vector := range document.Vectors {
		t.Run(vector.ID, func(t *testing.T) {
			got, err := BasisReference(vector.Input.Offer, vector.Input.Rail)
			if err != nil || got != vector.Basis {
				t.Fatalf("BasisReference() = %q, %v; want %q", got, err, vector.Basis)
			}
			wrong := Tuple{RailID: "other"}
			if vector.Input.Rail != nil {
				wrong = *vector.Input.Rail
				wrong.RailID = "other"
			}
			if _, err := BasisReference(vector.Input.Offer, &wrong); err == nil {
				t.Fatal("accepted a rail that the offer does not contain")
			}
		})
	}
}
