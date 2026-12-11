import React, { useState } from "react";
import { useUsers, useCreateUser, useUpdateUser } from "../../dashboard/hooks";
import { useAuth } from "../../../auth/AuthContext";
import { Button } from "../../../components/Button";
import { Badge } from "../../../components/Badge";
import { Select } from "../../../components/Select";
import { Modal } from "../../../components/Modal";
import { LoadingState, ErrorState } from "../../../components/StatusStates";
import type { UserRead, UserRole } from "../../../api/types";

export function UsersPage() {
  const { user: currentUser } = useAuth();
  const { data: users, isLoading, error, refetch } = useUsers(100, 0);

  const createUserMutation = useCreateUser();
  const updateUserMutation = useUpdateUser();

  // Create Modal State
  const [isCreateOpen, setIsCreateOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<UserRole>("assessor");
  const [createError, setCreateError] = useState<string | null>(null);

  // Status Change Confirmation Modal State
  const [statusUser, setStatusUser] = useState<UserRead | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);

  // Role Change Modal State
  const [roleUser, setRoleUser] = useState<UserRead | null>(null);
  const [selectedRole, setSelectedRole] = useState<UserRole>("assessor");
  const [roleError, setRoleError] = useState<string | null>(null);

  const handleOpenCreate = () => {
    setNewName("");
    setNewEmail("");
    setNewPassword("");
    setNewRole("assessor");
    setCreateError(null);
    setIsCreateOpen(true);
  };

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError(null);

    if (newPassword.length < 12) {
      setCreateError("Password must be at least 12 characters.");
      return;
    }

    try {
      await createUserMutation.mutateAsync({
        name: newName.trim(),
        email: newEmail.trim(),
        password: newPassword,
        role: newRole,
      });
      setIsCreateOpen(false);
      await refetch();
    } catch (err: any) {
      console.error("Create user error:", err);
      setCreateError(err.message || "Failed to create user.");
    }
  };

  const handleToggleActive = async () => {
    if (!statusUser) return;
    setStatusError(null);

    // Self-protection hint
    if (statusUser.id === currentUser?.id) {
      setStatusError("You cannot deactivate your own administrative account.");
      return;
    }

    try {
      await updateUserMutation.mutateAsync({
        userId: statusUser.id,
        payload: {
          is_active: !statusUser.is_active,
        },
      });
      setStatusUser(null);
    } catch (err: any) {
      setStatusError(err.message || "Failed to update user status.");
    }
  };

  const handleChangeRole = async () => {
    if (!roleUser) return;
    setRoleError(null);

    // Self-demotion hint
    if (roleUser.id === currentUser?.id && selectedRole !== "admin") {
      setRoleError("You cannot demote yourself from the admin role.");
      return;
    }

    try {
      await updateUserMutation.mutateAsync({
        userId: roleUser.id,
        payload: {
          role: selectedRole,
        },
      });
      setRoleUser(null);
    } catch (err: any) {
      setRoleError(err.message || "Failed to update user role.");
    }
  };

  if (isLoading) return <LoadingState message="Loading platform users..." />;
  if (error) {
    return <ErrorState title="Failed to load users" error={error} onRetry={() => refetch()} />;
  }

  const roleBadge = (r: UserRole) => {
    switch (r) {
      case "admin":
        return <Badge variant="purple">ADMIN</Badge>;
      case "assessor":
        return <Badge variant="info">ASSESSOR</Badge>;
      default:
        return <Badge variant="neutral">VIEWER</Badge>;
    }
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-extrabold tracking-tight text-slate-900 dark:text-white">User Management</h1>
          <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-400">
            Provision user accounts, configure role access privileges, and manage account statuses.
          </p>
        </div>
        <Button onClick={handleOpenCreate} data-testid="open-create-user-modal">
          Create User
        </Button>
      </div>

      {/* Users Table */}
      <div className="rounded-2xl bg-surface overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-surface-inset text-slate-600 dark:text-slate-400">
              <tr>
                <th className="py-3.5 px-5 font-semibold uppercase tracking-wider">Name</th>
                <th className="py-3.5 px-5 font-semibold uppercase tracking-wider">Email</th>
                <th className="py-3.5 px-5 font-semibold uppercase tracking-wider">Role</th>
                <th className="py-3.5 px-5 font-semibold uppercase tracking-wider">Status</th>
                <th className="py-3.5 px-5 font-semibold uppercase tracking-wider">Created</th>
                <th className="py-3.5 px-5 font-semibold uppercase tracking-wider text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/80 dark:divide-white/[0.04] text-slate-700 dark:text-slate-300">
              {(users || []).map((u: UserRead) => {
                const isSelf = u.id === currentUser?.id;
                return (
                  <tr key={u.id} className="hover:bg-surface-elevated/60 transition-colors">
                    <td className="py-3.5 px-5 font-medium text-slate-900 dark:text-slate-100">
                      {/* Untrusted content rendered purely as text */}
                      <span>{u.name}</span>
                      {isSelf && (
                        <span className="ml-2 text-xs bg-cyan-500/15 text-cyan-800 dark:text-cyan-300 px-2 py-0.5 rounded-md font-semibold">
                          You
                        </span>
                      )}
                    </td>
                    <td className="py-3.5 px-5 font-mono text-slate-600 dark:text-slate-400">{u.email}</td>
                    <td className="py-3.5 px-5">{roleBadge(u.role)}</td>
                    <td className="py-3.5 px-5">
                      {u.is_active ? (
                        <Badge size="sm" variant="success">Active</Badge>
                      ) : (
                        <Badge size="sm" variant="danger">Deactivated</Badge>
                      )}
                    </td>
                    <td className="py-3.5 px-5 font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                      {new Date(u.created_at).toLocaleDateString()}
                    </td>
                    <td className="py-3.5 px-5 text-right space-x-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => {
                          setRoleUser(u);
                          setSelectedRole(u.role);
                          setRoleError(null);
                        }}
                      >
                        Change Role
                      </Button>
                      <Button
                        size="sm"
                        variant={u.is_active ? "ghost" : "primary"}
                        onClick={() => {
                          setStatusUser(u);
                          setStatusError(null);
                        }}
                      >
                        {u.is_active ? "Deactivate" : "Activate"}
                      </Button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Create User Modal */}
      <Modal
        isOpen={isCreateOpen}
        onClose={() => setIsCreateOpen(false)}
        title="Create New User Account"
      >
        <form onSubmit={handleCreateSubmit} className="space-y-4">
          {createError && (
            <div role="alert" className="p-3.5 rounded-xl bg-rose-500/10 text-rose-800 dark:text-rose-200 text-xs">
              {createError}
            </div>
          )}

          <div className="space-y-3">
            <div>
              <label htmlFor="user-name-input" className="block text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300 mb-1.5">
                Full Name <span className="text-rose-600 dark:text-rose-400">*</span>
              </label>
              <input
                id="user-name-input"
                aria-label="Full Name"
                type="text"
                placeholder="Jane Doe"
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                className="block w-full rounded-xl bg-surface-inset px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 transition-colors focus:bg-surface-elevated focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
              />
            </div>

            <div>
              <label htmlFor="user-email-input" className="block text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300 mb-1.5">
                Email Address <span className="text-rose-600 dark:text-rose-400">*</span>
              </label>
              <input
                id="user-email-input"
                aria-label="Email Address"
                type="email"
                placeholder="jane@example.com"
                required
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                className="block w-full rounded-xl bg-surface-inset px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 transition-colors focus:bg-surface-elevated focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
              />
            </div>

            <div>
              <label htmlFor="user-password-input" className="block text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300 mb-1.5">
                Password (min 12 characters) <span className="text-rose-600 dark:text-rose-400">*</span>
              </label>
              <input
                id="user-password-input"
                data-testid="user-password-input"
                type="password"
                placeholder="••••••••••••"
                required
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="block w-full rounded-xl bg-surface-inset px-3.5 py-2.5 text-sm text-slate-900 dark:text-slate-100 placeholder-slate-400 dark:placeholder-slate-500 transition-colors focus:bg-surface-elevated focus:outline-none focus:ring-2 focus:ring-cyan-500/30"
              />
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">Must be at least 12 characters long.</p>
            </div>
          </div>

          <Select
            label="Platform Role"
            value={newRole}
            onChange={(e: React.ChangeEvent<HTMLSelectElement>) => setNewRole(e.target.value as UserRole)}
            options={[
              { label: "Assessor (Launch scans, verify findings, generate reports)", value: "assessor" },
              { label: "Admin (Full platform and user administration)", value: "admin" },
              { label: "Viewer (Read-only access across findings and reports)", value: "viewer" },
            ]}
          />

          <div className="flex justify-end gap-3 pt-3">
            <Button type="button" variant="ghost" onClick={() => setIsCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              data-testid="submit-create-user"
              onClick={handleCreateSubmit}
              isLoading={createUserMutation.isPending}
            >
              Submit Create User
            </Button>
          </div>
        </form>
      </Modal>

      {/* Role Change Modal */}
      {roleUser && (
        <Modal
          isOpen={Boolean(roleUser)}
          onClose={() => setRoleUser(null)}
          title={`Change Role: ${roleUser.name}`}
        >
          <div className="space-y-4 text-xs">
            {roleError && (
              <div role="alert" className="p-3.5 rounded-xl bg-rose-500/10 text-rose-800 dark:text-rose-200">
                {roleError}
              </div>
            )}

            {roleUser.id === currentUser?.id && (
              <div className="p-3.5 rounded-xl bg-amber-500/10 text-amber-800 dark:text-amber-200">
                Note: Demoting your own account from Admin will revoke your administrative access.
              </div>
            )}

            <Select
              label="Select New Role"
              value={selectedRole}
              onChange={(e: React.ChangeEvent<HTMLSelectElement>) => setSelectedRole(e.target.value as UserRole)}
              options={[
                { label: "Admin", value: "admin" },
                { label: "Assessor", value: "assessor" },
                { label: "Viewer", value: "viewer" },
              ]}
            />

            <div className="flex justify-end gap-3 pt-3">
              <Button type="button" variant="ghost" onClick={() => setRoleUser(null)}>
                Cancel
              </Button>
              <Button
                type="button"
                isLoading={updateUserMutation.isPending}
                onClick={handleChangeRole}
              >
                Save Role
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {/* Status Confirmation Modal */}
      {statusUser && (
        <Modal
          isOpen={Boolean(statusUser)}
          onClose={() => setStatusUser(null)}
          title={statusUser.is_active ? "Deactivate User Account" : "Activate User Account"}
        >
          <div className="space-y-4 text-xs">
            {statusError && (
              <div role="alert" className="p-3.5 rounded-xl bg-rose-500/10 text-rose-800 dark:text-rose-200">
                {statusError}
              </div>
            )}

            <p className="text-slate-700 dark:text-slate-300">
              Are you sure you want to {statusUser.is_active ? "deactivate" : "activate"} user{" "}
              <strong className="text-slate-900 dark:text-slate-100 font-semibold">{statusUser.name}</strong> ({statusUser.email})?
            </p>

            {statusUser.is_active && (
              <p className="text-amber-700 dark:text-amber-400">
                Deactivated users cannot authenticate or access platform API services.
              </p>
            )}

            <div className="flex justify-end gap-3 pt-3">
              <Button type="button" variant="ghost" onClick={() => setStatusUser(null)}>
                Cancel
              </Button>
              <Button
                type="button"
                variant={statusUser.is_active ? "danger" : "primary"}
                isLoading={updateUserMutation.isPending}
                onClick={handleToggleActive}
              >
                {statusUser.is_active ? "Confirm Deactivation" : "Confirm Activation"}
              </Button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}
