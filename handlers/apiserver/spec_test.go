package apiserver

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSpecValid(t *testing.T) {
	spec, err := GetSpec()
	require.NoError(t, err)
	require.NoError(t, spec.Validate(t.Context()))
}
