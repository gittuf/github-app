// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/google/go-github/v61/github"
)

func TestHandlePullRequestReviewActionFiltering(t *testing.T) {
	t.Parallel()

	newEvent := func(action, state string) *github.PullRequestReviewEvent {
		return &github.PullRequestReviewEvent{
			Action: github.String(action),
			Repo: &github.Repository{
				Name:  github.String("example"),
				Owner: &github.User{Login: github.String("gittuf")},
			},
			Installation: &github.Installation{
				ID: github.Int64(1),
			},
			PullRequest: &github.PullRequest{
				Number: github.Int(42),
				Base: &github.PullRequestBranch{
					Ref: github.String("main"),
					Repo: &github.Repository{
						// Invalid URL forces an immediate url.Parse error if
						// the handler does not return early before cloning.
						CloneURL: github.String("://invalid-clone-url"),
					},
				},
			},
			Review: &github.PullRequestReview{
				ID:    github.Int64(100),
				State: github.String(state),
				User: &github.User{
					Login: github.String("reviewer"),
					ID:    github.Int64(7),
				},
			},
		}
	}

	ignoredCases := []struct {
		name   string
		action string
		state  string
	}{
		{
			name:   "edited review",
			action: "edited",
			state:  "approved",
		},
		{
			name:   "unknown review action",
			action: "reopened",
			state:  "approved",
		},
		{
			name:   "submitted comment review",
			action: reviewTypeSubmitted,
			state:  "commented",
		},
		{
			name:   "submitted changes requested review",
			action: reviewTypeSubmitted,
			state:  "changes_requested",
		},
	}

	for _, tc := range ignoredCases {
		t.Run("ignores "+tc.name, func(t *testing.T) {
			t.Parallel()

			app := &GittufApp{Params: &EnvConfig{GitHubURL: DefaultGitHubURL}}
			if err := app.handlePullRequestReview(context.Background(), newEvent(tc.action, tc.state)); err != nil {
				t.Fatalf("expected nil error for %s, got: %v", tc.name, err)
			}
		})
	}

	handledCases := []struct {
		name   string
		action string
		state  string
	}{
		{
			name:   "submitted approval",
			action: reviewTypeSubmitted,
			state:  reviewStateApproved,
		},
		{
			name:   "dismissed review",
			action: reviewTypeDismissed,
			state:  "dismissed",
		},
	}

	for _, tc := range handledCases {
		t.Run("processes "+tc.name, func(t *testing.T) {
			t.Parallel()

			app := &GittufApp{Params: &EnvConfig{GitHubURL: DefaultGitHubURL}}
			err := app.handlePullRequestReview(context.Background(), newEvent(tc.action, tc.state))
			if err == nil {
				t.Fatalf("expected %s to proceed past action filter and fail on invalid clone URL", tc.name)
			}
			var urlErr *url.Error
			if !errors.As(err, &urlErr) {
				t.Fatalf("expected *url.Error (reached clone URL parsing), got %T: %v", err, err)
			}
		})
	}
}
