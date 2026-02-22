package permission

import (
	"testing"
)

func TestNewPermission(t *testing.T) {
	tests := []struct {
		name      string
		cfg       Config
		wantErr   bool
		errString string
	}{
		{
			name: "RBAC model",
			cfg: Config{
				ModelType: ModelRBAC,
			},
			wantErr: false,
		},
		{
			name: "ACL model",
			cfg: Config{
				ModelType: ModelACL,
			},
			wantErr: false,
		},
		{
			name: "ABAC model",
			cfg: Config{
				ModelType: ModelABAC,
			},
			wantErr: false,
		},
		{
			name: "RBAC with domain model",
			cfg: Config{
				ModelType: ModelRBACWithDomain,
			},
			wantErr: false,
		},
		{
			name: "Invalid model",
			cfg: Config{
				ModelType: "invalid",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			perm, err := New(tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr && perm == nil {
				t.Error("New() returned nil permission")
			}
		})
	}
}

func TestPermission_AddAndRemovePolicy(t *testing.T) {
	perm, err := New(Config{ModelType: ModelRBAC})
	if err != nil {
		t.Fatal(err)
	}

	// Add policy
	added, err := perm.AddPolicy("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !added {
		t.Error("AddPolicy() should return true for new policy")
	}

	// Add duplicate policy
	added, err = perm.AddPolicy("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if added {
		t.Error("AddPolicy() should return false for duplicate policy")
	}

	// Check policy exists
	allowed, err := perm.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !allowed {
		t.Error("Enforce() should return true for existing policy")
	}

	// Remove policy
	removed, err := perm.RemovePolicy("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Error("RemovePolicy() should return true for existing policy")
	}

	// Check policy removed
	allowed, err = perm.Enforce("alice", "data1", "read")
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Error("Enforce() should return false after policy removal")
	}
}

func TestPermission_GetPolicy(t *testing.T) {
	perm, err := New(Config{ModelType: ModelRBAC})
	if err != nil {
		t.Fatal(err)
	}

	// Add multiple policies
	_, _ = perm.AddPolicy("alice", "data1", "read")
	_, _ = perm.AddPolicy("bob", "data2", "write")
	_, _ = perm.AddPolicy("charlie", "data3", "read")

	policies, err := perm.GetPolicy()
	if err != nil {
		t.Fatal(err)
	}

	if len(policies) != 3 {
		t.Errorf("GetPolicy() returned %d policies, want 3", len(policies))
	}
}

func TestPermission_Concurrent(t *testing.T) {
	perm, err := New(Config{ModelType: ModelRBAC})
	if err != nil {
		t.Fatal(err)
	}

	// Test concurrent access
	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func(id int) {
			_, _ = perm.AddPolicy("user", "data", "read")
			_, _ = perm.Enforce("user", "data", "read")
			_, _ = perm.GetPolicy()
			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}
}
