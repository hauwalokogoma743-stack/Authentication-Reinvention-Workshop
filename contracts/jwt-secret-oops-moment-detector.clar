;; JWT Secret Oops Moment Detector Contract
;; Finds 'secret123' in source code 3 months after production deployment

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u200))
(define-constant err-secret-not-found (err u201))
(define-constant err-already-exposed (err u202))
(define-constant err-invalid-severity (err u203))
(define-constant err-unauthorized (err u204))
(define-constant err-secret-in-use (err u205))
(define-constant err-rotation-too-soon (err u206))

;; Severity levels
(define-constant severity-low u1)
(define-constant severity-medium u2)
(define-constant severity-high u3)
(define-constant severity-critical u4)

;; Time constants (in blocks)
(define-constant blocks-per-day u144)
(define-constant rotation-cooldown (* blocks-per-day u7)) ;; 7 days

;; Data Variables
(define-data-var total-secrets-exposed uint u0)
(define-data-var total-rotations uint u0)
(define-data-var active-incidents uint u0)
(define-data-var average-discovery-time uint u0)

;; Data Maps
(define-map exposed-secrets
  (string-ascii 100)
  {
    secret-value: (string-ascii 100),
    file-path: (string-ascii 200),
    line-number: uint,
    discovered-at: uint,
    exposed-at: uint,
    severity: uint,
    is-rotated: bool,
    rotated-at: uint,
    discovery-time: uint,
    reporter: principal
  }
)

(define-map deployment-info
  (string-ascii 50)
  {
    deployed-at: uint,
    environment: (string-ascii 20),
    has-secrets: bool,
    secrets-count: uint
  }
)

(define-map secret-usage
  (string-ascii 100)
  {
    usage-count: uint,
    last-accessed: uint,
    services-using: (list 10 (string-ascii 50)),
    is-active: bool
  }
)

(define-map rotation-history
  { secret-id: (string-ascii 100), rotation-id: uint }
  {
    old-secret: (string-ascii 100),
    new-secret: (string-ascii 100),
    rotated-by: principal,
    rotated-at: uint,
    reason: (string-ascii 150)
  }
)

(define-map scanning-results
  uint
  {
    scan-id: uint,
    scanned-at: uint,
    files-scanned: uint,
    secrets-found: uint,
    repository: (string-ascii 100)
  }
)

(define-map alerts
  uint
  {
    alert-id: uint,
    secret-id: (string-ascii 100),
    created-at: uint,
    severity: uint,
    message: (string-ascii 250),
    acknowledged: bool,
    acknowledged-by: (optional principal)
  }
)

;; Private Functions
(define-private (calculate-discovery-time (exposed-at uint) (discovered-at uint))
  (if (> discovered-at exposed-at)
    (- discovered-at exposed-at)
    u0
  )
)

(define-private (get-severity-multiplier (severity uint))
  (if (is-eq severity severity-critical)
    u4
    (if (is-eq severity severity-high)
      u3
      (if (is-eq severity severity-medium)
        u2
        u1
      )
    )
  )
)

(define-private (increment-exposed-secrets)
  (begin
    (var-set total-secrets-exposed (+ (var-get total-secrets-exposed) u1))
    (var-set active-incidents (+ (var-get active-incidents) u1))
    (var-get total-secrets-exposed)
  )
)

(define-private (increment-rotations)
  (begin
    (var-set total-rotations (+ (var-get total-rotations) u1))
    (var-get total-rotations)
  )
)

(define-private (update-average-discovery-time (new-discovery-time uint))
  (let
    (
      (current-avg (var-get average-discovery-time))
      (total-exposed (var-get total-secrets-exposed))
    )
    (if (is-eq total-exposed u0)
      (var-set average-discovery-time new-discovery-time)
      (var-set average-discovery-time 
        (/ (+ (* current-avg total-exposed) new-discovery-time) 
           (+ total-exposed u1))
      )
    )
    (var-get average-discovery-time)
  )
)

;; Public Functions

;; Record a secret exposure incident
(define-public (record-exposure 
    (secret-id (string-ascii 100))
    (file-path (string-ascii 200))
    (line-number uint)
    (deployed-at uint)
    (severity uint))
  (begin
    (asserts! (is-none (map-get? exposed-secrets secret-id)) err-already-exposed)
    (asserts! (and (>= severity severity-low) (<= severity severity-critical)) err-invalid-severity)
    
    (let
      (
        (discovery-time (calculate-discovery-time deployed-at stacks-block-height))
      )
      (map-set exposed-secrets secret-id {
        secret-value: secret-id,
        file-path: file-path,
        line-number: line-number,
        discovered-at: stacks-block-height,
        exposed-at: deployed-at,
        severity: severity,
        is-rotated: false,
        rotated-at: u0,
        discovery-time: discovery-time,
        reporter: tx-sender
      })
      
      (increment-exposed-secrets)
      (update-average-discovery-time discovery-time)
      (ok secret-id)
    )
  )
)

;; Rotate an exposed secret
(define-public (rotate-secret 
    (old-secret-id (string-ascii 100))
    (new-secret-id (string-ascii 100))
    (reason (string-ascii 150)))
  (let
    (
      (secret-data (unwrap! (map-get? exposed-secrets old-secret-id) err-secret-not-found))
      (usage-data (default-to
        { usage-count: u0, last-accessed: u0, services-using: (list), is-active: true }
        (map-get? secret-usage old-secret-id)
      ))
    )
    (asserts! (get is-active usage-data) err-secret-in-use)
    (asserts! (not (get is-rotated secret-data)) err-already-exposed)
    
    (let
      (
        (time-since-discovery (- stacks-block-height (get discovered-at secret-data)))
      )
      ;; Allow immediate rotation for critical severity
      (asserts! 
        (or 
          (is-eq (get severity secret-data) severity-critical)
          (>= time-since-discovery rotation-cooldown)
        )
        err-rotation-too-soon
      )
      
      (map-set exposed-secrets old-secret-id
        (merge secret-data {
          is-rotated: true,
          rotated-at: stacks-block-height
        })
      )
      
      (map-set secret-usage old-secret-id
        (merge usage-data { is-active: false })
      )
      
      (map-set rotation-history 
        { secret-id: old-secret-id, rotation-id: (var-get total-rotations) }
        {
          old-secret: old-secret-id,
          new-secret: new-secret-id,
          rotated-by: tx-sender,
          rotated-at: stacks-block-height,
          reason: reason
        }
      )
      
      (var-set active-incidents (if (> (var-get active-incidents) u0) 
        (- (var-get active-incidents) u1) 
        u0)
      )
      (increment-rotations)
      (ok new-secret-id)
    )
  )
)

;; Record deployment information
(define-public (record-deployment 
    (deployment-id (string-ascii 50))
    (environment (string-ascii 20)))
  (begin
    (map-set deployment-info deployment-id {
      deployed-at: stacks-block-height,
      environment: environment,
      has-secrets: false,
      secrets-count: u0
    })
    (ok deployment-id)
  )
)

;; Create an alert for exposed secret
(define-public (create-alert 
    (alert-id uint)
    (secret-id (string-ascii 100))
    (severity uint)
    (message (string-ascii 250)))
  (begin
    (asserts! (is-some (map-get? exposed-secrets secret-id)) err-secret-not-found)
    (asserts! (and (>= severity severity-low) (<= severity severity-critical)) err-invalid-severity)
    
    (map-set alerts alert-id {
      alert-id: alert-id,
      secret-id: secret-id,
      created-at: stacks-block-height,
      severity: severity,
      message: message,
      acknowledged: false,
      acknowledged-by: none
    })
    (ok alert-id)
  )
)

;; Acknowledge an alert
(define-public (acknowledge-alert (alert-id uint))
  (let
    (
      (alert-data (unwrap! (map-get? alerts alert-id) err-secret-not-found))
    )
    (map-set alerts alert-id
      (merge alert-data {
        acknowledged: true,
        acknowledged-by: (some tx-sender)
      })
    )
    (ok true)
  )
)

;; Record scanning results
(define-public (record-scan 
    (scan-id uint)
    (repository (string-ascii 100))
    (files-scanned uint)
    (secrets-found uint))
  (begin
    (map-set scanning-results scan-id {
      scan-id: scan-id,
      scanned-at: stacks-block-height,
      files-scanned: files-scanned,
      secrets-found: secrets-found,
      repository: repository
    })
    (ok scan-id)
  )
)

;; Track secret usage
(define-public (track-secret-usage 
    (secret-id (string-ascii 100))
    (service (string-ascii 50)))
  (let
    (
      (current-usage (default-to
        { usage-count: u0, last-accessed: u0, services-using: (list), is-active: true }
        (map-get? secret-usage secret-id)
      ))
    )
    (map-set secret-usage secret-id
      (merge current-usage {
        usage-count: (+ (get usage-count current-usage) u1),
        last-accessed: stacks-block-height,
        services-using: (unwrap-panic (as-max-len? 
          (append (get services-using current-usage) service) 
          u10))
      })
    )
    (ok true)
  )
)

;; Read-only functions

(define-read-only (is-secret-exposed (secret-id (string-ascii 100)))
  (ok (is-some (map-get? exposed-secrets secret-id)))
)

(define-read-only (get-secret-info (secret-id (string-ascii 100)))
  (ok (map-get? exposed-secrets secret-id))
)

(define-read-only (get-rotation-history (secret-id (string-ascii 100)) (rotation-id uint))
  (ok (map-get? rotation-history { secret-id: secret-id, rotation-id: rotation-id }))
)

(define-read-only (get-deployment-info (deployment-id (string-ascii 50)))
  (ok (map-get? deployment-info deployment-id))
)

(define-read-only (get-alert-info (alert-id uint))
  (ok (map-get? alerts alert-id))
)

(define-read-only (get-scan-results (scan-id uint))
  (ok (map-get? scanning-results scan-id))
)

(define-read-only (get-secret-usage (secret-id (string-ascii 100)))
  (ok (map-get? secret-usage secret-id))
)

(define-read-only (get-total-exposed-secrets)
  (ok (var-get total-secrets-exposed))
)

(define-read-only (get-total-rotations)
  (ok (var-get total-rotations))
)

(define-read-only (get-active-incidents)
  (ok (var-get active-incidents))
)

(define-read-only (get-average-discovery-time)
  (ok (var-get average-discovery-time))
)

(define-read-only (get-severity-name (severity uint))
  (ok
    (if (is-eq severity severity-low)
      "Low"
      (if (is-eq severity severity-medium)
        "Medium"
        (if (is-eq severity severity-high)
          "High"
          (if (is-eq severity severity-critical)
            "Critical"
            "Unknown"
          )
        )
      )
    )
  )
)

(define-read-only (calculate-risk-score (secret-id (string-ascii 100)))
  (let
    (
      (secret-data (unwrap! (map-get? exposed-secrets secret-id) err-secret-not-found))
      (time-exposed (- stacks-block-height (get exposed-at secret-data)))
      (severity-multiplier (get-severity-multiplier (get severity secret-data)))
    )
    (ok (* time-exposed severity-multiplier))
  )
)

(define-read-only (is-rotation-allowed (secret-id (string-ascii 100)))
  (let
    (
      (secret-data (unwrap! (map-get? exposed-secrets secret-id) err-secret-not-found))
      (time-since-discovery (- stacks-block-height (get discovered-at secret-data)))
    )
    (ok 
      (or 
        (is-eq (get severity secret-data) severity-critical)
        (>= time-since-discovery rotation-cooldown)
      )
    )
  )
)

;; title: jwt-secret-oops-moment-detector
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

