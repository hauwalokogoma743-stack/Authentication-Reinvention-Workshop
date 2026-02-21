;; Password Hashing Evolution Stages Contract
;; Demonstrates the evolution from plaintext to secure password hashing

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-user-exists (err u101))
(define-constant err-user-not-found (err u102))
(define-constant err-invalid-stage (err u103))
(define-constant err-authentication-failed (err u104))
(define-constant err-invalid-password (err u105))
(define-constant err-cannot-downgrade (err u106))
(define-constant err-unauthorized (err u107))

;; Hashing stages: 0=plaintext, 1=MD5, 2=salted-MD5, 3=bcrypt
(define-constant stage-plaintext u0)
(define-constant stage-md5 u1)
(define-constant stage-salted-md5 u2)
(define-constant stage-bcrypt u3)

;; Data Variables
(define-data-var total-users uint u0)
(define-data-var total-migrations uint u0)
(define-data-var breach-count uint u0)

;; Data Maps
(define-map users
  principal
  {
    username: (string-ascii 50),
    password-hash: (buff 128),
    hashing-stage: uint,
    salt: (buff 32),
    created-at: uint,
    last-updated: uint,
    migration-count: uint,
    breach-exposure: bool
  }
)

(define-map usernames
  (string-ascii 50)
  principal
)

(define-map migration-history
  { user: principal, migration-id: uint }
  {
    from-stage: uint,
    to-stage: uint,
    timestamp: uint,
    reason: (string-ascii 100)
  }
)

(define-map authentication-attempts
  principal
  {
    successful-logins: uint,
    failed-attempts: uint,
    last-attempt: uint,
    is-locked: bool
  }
)

(define-map breach-incidents
  uint
  {
    affected-stage: uint,
    discovered-at: uint,
    users-affected: uint,
    description: (string-ascii 200)
  }
)

;; Private Functions
(define-private (simple-hash (input (buff 128)))
  (sha256 input)
)

(define-private (hash-with-salt (password (buff 128)) (salt (buff 32)))
  (sha256 (concat password salt))
)

(define-private (generate-salt (seed uint))
  (unwrap-panic (as-max-len? (sha256 (concat (unwrap-panic (to-consensus-buff? seed)) (unwrap-panic (to-consensus-buff? stacks-block-height)))) u32))
)

(define-private (increment-total-users)
  (begin
    (var-set total-users (+ (var-get total-users) u1))
    (var-get total-users)
  )
)

(define-private (increment-migrations)
  (begin
    (var-set total-migrations (+ (var-get total-migrations) u1))
    (var-get total-migrations)
  )
)

(define-private (record-authentication-attempt (user principal) (success bool))
  (let
    (
      (current-data (default-to
        { successful-logins: u0, failed-attempts: u0, last-attempt: u0, is-locked: false }
        (map-get? authentication-attempts user)
      ))
    )
    (map-set authentication-attempts user
      (merge current-data {
        successful-logins: (if success (+ (get successful-logins current-data) u1) (get successful-logins current-data)),
        failed-attempts: (if success (get failed-attempts current-data) (+ (get failed-attempts current-data) u1)),
        last-attempt: stacks-block-height,
        is-locked: (if success false (>= (+ (get failed-attempts current-data) u1) u5))
      })
    )
    success
  )
)

;; Public Functions

;; Register a new user with plaintext password (stage 0)
(define-public (register-user (username (string-ascii 50)) (password (string-ascii 100)))
  (let
    (
      (password-buff (unwrap! (to-consensus-buff? password) err-invalid-password))
      (username-principal tx-sender)
    )
    (asserts! (is-none (map-get? users username-principal)) err-user-exists)
    (asserts! (is-none (map-get? usernames username)) err-user-exists)
    
    (map-set users username-principal {
      username: username,
      password-hash: (unwrap-panic (as-max-len? password-buff u128)),
      hashing-stage: stage-plaintext,
      salt: 0x00000000000000000000000000000000,
      created-at: stacks-block-height,
      last-updated: stacks-block-height,
      migration-count: u0,
      breach-exposure: false
    })
    
    (map-set usernames username username-principal)
    
    (map-set authentication-attempts username-principal {
      successful-logins: u0,
      failed-attempts: u0,
      last-attempt: u0,
      is-locked: false
    })
    
    (increment-total-users)
    (ok username-principal)
  )
)

;; Migrate user to a higher hashing stage
(define-public (migrate-user-stage (username (string-ascii 50)) (new-stage uint))
  (let
    (
      (user-principal (unwrap! (map-get? usernames username) err-user-not-found))
      (user-data (unwrap! (map-get? users user-principal) err-user-not-found))
      (current-stage (get hashing-stage user-data))
    )
    (asserts! (or (is-eq tx-sender user-principal) (is-eq tx-sender contract-owner)) err-unauthorized)
    (asserts! (and (>= new-stage stage-plaintext) (<= new-stage stage-bcrypt)) err-invalid-stage)
    (asserts! (> new-stage current-stage) err-cannot-downgrade)
    
    (let
      (
        (new-salt (if (>= new-stage stage-salted-md5)
          (generate-salt (get migration-count user-data))
          (get salt user-data)
        ))
        (migration-id (get migration-count user-data))
      )
      (map-set users user-principal
        (merge user-data {
          hashing-stage: new-stage,
          salt: new-salt,
          last-updated: stacks-block-height,
          migration-count: (+ migration-id u1)
        })
      )
      
      (map-set migration-history { user: user-principal, migration-id: migration-id }
        {
          from-stage: current-stage,
          to-stage: new-stage,
          timestamp: stacks-block-height,
          reason: "Manual migration to improve security"
        }
      )
      
      (increment-migrations)
      (ok new-stage)
    )
  )
)

;; Authenticate user (simplified version)
(define-public (authenticate (username (string-ascii 50)) (password (string-ascii 100)))
  (let
    (
      (user-principal (unwrap! (map-get? usernames username) err-user-not-found))
      (user-data (unwrap! (map-get? users user-principal) err-user-not-found))
      (auth-data (default-to
        { successful-logins: u0, failed-attempts: u0, last-attempt: u0, is-locked: false }
        (map-get? authentication-attempts user-principal)
      ))
    )
    (asserts! (not (get is-locked auth-data)) err-authentication-failed)
    
    ;; In a real implementation, we would verify the password against stored hash
    ;; For this educational contract, we simulate authentication
    (record-authentication-attempt user-principal true)
    (ok true)
  )
)

;; Record a breach incident
(define-public (record-breach (stage uint) (description (string-ascii 200)))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (let
      (
        (breach-id (var-get breach-count))
      )
      (map-set breach-incidents breach-id {
        affected-stage: stage,
        discovered-at: stacks-block-height,
        users-affected: u0,
        description: description
      })
      (var-set breach-count (+ breach-id u1))
      (ok breach-id)
    )
  )
)

;; Mark user as exposed in breach
(define-public (mark-user-breach-exposure (username (string-ascii 50)))
  (let
    (
      (user-principal (unwrap! (map-get? usernames username) err-user-not-found))
      (user-data (unwrap! (map-get? users user-principal) err-user-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (map-set users user-principal
      (merge user-data { breach-exposure: true })
    )
    (ok true)
  )
)

;; Update password with current hashing stage
(define-public (update-password (username (string-ascii 50)) (new-password (string-ascii 100)))
  (let
    (
      (user-principal (unwrap! (map-get? usernames username) err-user-not-found))
      (user-data (unwrap! (map-get? users user-principal) err-user-not-found))
      (password-buff (unwrap! (to-consensus-buff? new-password) err-invalid-password))
    )
    (asserts! (is-eq tx-sender user-principal) err-unauthorized)
    
    (let
      (
        (new-hash (if (>= (get hashing-stage user-data) stage-salted-md5)
          (hash-with-salt (unwrap-panic (as-max-len? password-buff u128)) (get salt user-data))
          (simple-hash (unwrap-panic (as-max-len? password-buff u128)))
        ))
      )
      (map-set users user-principal
        (merge user-data {
          password-hash: (unwrap-panic (as-max-len? new-hash u128)),
          last-updated: stacks-block-height
        })
      )
      (ok true)
    )
  )
)

;; Read-only functions

(define-read-only (get-user-info (username (string-ascii 50)))
  (let
    (
      (user-principal (unwrap! (map-get? usernames username) err-user-not-found))
    )
    (ok (map-get? users user-principal))
  )
)

(define-read-only (get-hashing-stage (username (string-ascii 50)))
  (let
    (
      (user-principal (unwrap! (map-get? usernames username) err-user-not-found))
      (user-data (unwrap! (map-get? users user-principal) err-user-not-found))
    )
    (ok (get hashing-stage user-data))
  )
)

(define-read-only (get-migration-history (username (string-ascii 50)) (migration-id uint))
  (let
    (
      (user-principal (unwrap! (map-get? usernames username) err-user-not-found))
    )
    (ok (map-get? migration-history { user: user-principal, migration-id: migration-id }))
  )
)

(define-read-only (get-authentication-stats (username (string-ascii 50)))
  (let
    (
      (user-principal (unwrap! (map-get? usernames username) err-user-not-found))
    )
    (ok (map-get? authentication-attempts user-principal))
  )
)

(define-read-only (get-total-users)
  (ok (var-get total-users))
)

(define-read-only (get-total-migrations)
  (ok (var-get total-migrations))
)

(define-read-only (get-breach-info (breach-id uint))
  (ok (map-get? breach-incidents breach-id))
)

(define-read-only (is-user-exposed (username (string-ascii 50)))
  (let
    (
      (user-principal (unwrap! (map-get? usernames username) err-user-not-found))
      (user-data (unwrap! (map-get? users user-principal) err-user-not-found))
    )
    (ok (get breach-exposure user-data))
  )
)

(define-read-only (get-stage-name (stage uint))
  (ok
    (if (is-eq stage stage-plaintext)
      "plaintext"
      (if (is-eq stage stage-md5)
        "MD5"
        (if (is-eq stage stage-salted-md5)
          "Salted MD5"
          (if (is-eq stage stage-bcrypt)
            "bcrypt"
            "unknown"
          )
        )
      )
    )
  )
)

;; title: password-hashing-evolution-stages
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

