;; thermosphere-asset-log
;; Manages tracked objects with authorization and custody controls

;; ========================================
;; CONSTANTS - ERROR RESPONSES
;; ========================================

(define-constant ERR_NOT_FOUND (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_FORMAT (err u403))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u404))
(define-constant ERR_NOT_AUTHORIZED (err u405))
(define-constant ERR_INVALID_SOURCE (err u406))
(define-constant ERR_FORBIDDEN (err u407))
(define-constant ERR_ACCESS_DENIED (err u408))
(define-constant ERR_INVALID_TOKEN (err u409))
(define-constant ERR_INVALID_ADDRESS (err u410))
(define-constant ERR_ALREADY_MONITORING (err u411))
(define-constant ERR_NOT_MONITORING (err u412))

;; Contract owner principal
(define-constant DEPLOYER_ADDRESS tx-sender)

;; ========================================
;; DATA VARIABLES - STATE MANAGEMENT
;; ========================================

(define-data-var registry-counter uint u0)

;; ========================================
;; DATA STRUCTURES - MAPS
;; ========================================

(define-map debris-catalog
  { object-id: uint }
  {
    designation: (string-ascii 64),
    owner-principal: principal,
    weight-measurement: uint,
    registration-height: uint,
    origin-ref: (string-ascii 32),
    notes: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

(define-map observer-watchlist
  { observer-addr: principal, observed-object: uint }
  {
    watch-start-height: uint,
    watch-last-update: uint
  }
)

(define-map viewer-authorization
  { object-id: uint, viewer-addr: principal }
  {
    is-authorized: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)

;; ========================================
;; READ-ONLY FUNCTIONS - QUERIES
;; ========================================

(define-read-only (query-observation-state (object-id uint))
  (ok (check-if-monitored object-id tx-sender))
)

(define-read-only (query-authorization-state (object-id uint) (user-addr principal))
  (ok (verify-viewer-access object-id user-addr))
)

;; ========================================
;; PRIVATE HELPERS - EXISTENCE CHECKS
;; ========================================

(define-private (verify-object-exists (object-id uint))
  (is-some (map-get? debris-catalog { object-id: object-id }))
)

(define-private (confirm-ownership (object-id uint) (user-addr principal))
  (match (map-get? debris-catalog { object-id: object-id })
    catalog-entry (is-eq (get owner-principal catalog-entry) user-addr)
    false
  )
)

(define-private (validate-principal-address (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (verify-viewer-access (object-id uint) (user-addr principal))
  (match (map-get? viewer-authorization { object-id: object-id, viewer-addr: user-addr })
    auth-entry (get is-authorized auth-entry)
    false
  )
)

(define-private (check-if-monitored (object-id uint) (user-addr principal))
  (is-some (map-get? observer-watchlist { observer-addr: user-addr, observed-object: object-id }))
)

(define-private (retrieve-object-mass (object-id uint))
  (default-to u0 
    (get weight-measurement 
      (map-get? debris-catalog { object-id: object-id })
    )
  )
)

;; ========================================
;; PRIVATE HELPERS - TAG VALIDATION
;; ========================================

(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; ========================================
;; PUBLIC INTERFACE - REGISTRATION
;; ========================================

(define-public (catalog-new-object (designation (string-ascii 64)) (weight uint) (origin (string-ascii 32)) 
                                    (notes (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get registry-counter) u1))
    )
    (asserts! (> (len designation) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len designation) u65) ERR_INVALID_FORMAT)
    (asserts! (> weight u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< weight u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len origin) u0) ERR_INVALID_SOURCE)
    (asserts! (< (len origin) u33) ERR_INVALID_SOURCE)
    (asserts! (> (len notes) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len notes) u129) ERR_INVALID_FORMAT)
    (asserts! (validate-tag-collection tags) ERR_INVALID_FORMAT)

    (map-insert debris-catalog
      { object-id: next-id }
      {
        designation: designation,
        owner-principal: tx-sender,
        weight-measurement: weight,
        registration-height: block-height,
        origin-ref: origin,
        notes: notes,
        category-tags: tags
      }
    )

    (map-insert viewer-authorization
      { object-id: next-id, viewer-addr: tx-sender }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (var-set registry-counter next-id)
    (ok next-id)
  )
)

;; ========================================
;; PUBLIC INTERFACE - METADATA UPDATES
;; ========================================

(define-public (modify-object-data (object-id uint) (new-designation (string-ascii 64)) (new-weight uint) 
                                    (new-origin (string-ascii 32)) (new-notes (string-ascii 128)) 
                                    (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal catalog-entry) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len new-designation) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len new-designation) u65) ERR_INVALID_FORMAT)
    (asserts! (> new-weight u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< new-weight u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len new-origin) u0) ERR_INVALID_SOURCE)
    (asserts! (< (len new-origin) u33) ERR_INVALID_SOURCE)
    (asserts! (> (len new-notes) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len new-notes) u129) ERR_INVALID_FORMAT)
    (asserts! (validate-tag-collection new-tags) ERR_INVALID_FORMAT)

    (map-set debris-catalog
      { object-id: object-id }
      (merge catalog-entry { 
        designation: new-designation, 
        weight-measurement: new-weight, 
        origin-ref: new-origin, 
        notes: new-notes, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC INTERFACE - DELETION
;; ========================================

(define-public (purge-catalog-entry (object-id uint))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (is-eq (get owner-principal catalog-entry) tx-sender) ERR_NOT_AUTHORIZED)

    (map-delete debris-catalog { object-id: object-id })
    (ok true)
  )
)

;; ========================================
;; PUBLIC INTERFACE - OBSERVATION TRACKING
;; ========================================

(define-public (commence-observation (object-id uint))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (verify-viewer-access object-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (check-if-monitored object-id tx-sender)) ERR_ALREADY_MONITORING)

    (map-insert observer-watchlist
      { observer-addr: tx-sender, observed-object: object-id }
      {
        watch-start-height: block-height,
        watch-last-update: block-height
      }
    )
    (ok true)
  )
)

(define-public (terminate-observation (object-id uint))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (check-if-monitored object-id tx-sender) ERR_NOT_MONITORING)

    (map-delete observer-watchlist { observer-addr: tx-sender, observed-object: object-id })
    (ok true)
  )
)

;; ========================================
;; PUBLIC INTERFACE - ACCESS GRANTS
;; ========================================

(define-public (authorize-viewer (object-id uint) (recipient-addr principal))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (confirm-ownership object-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq recipient-addr tx-sender)) ERR_INVALID_TOKEN)

    (map-set viewer-authorization
      { object-id: object-id, viewer-addr: recipient-addr }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (deauthorize-viewer (object-id uint) (recipient-addr principal))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
      (auth-entry (unwrap! (map-get? viewer-authorization { object-id: object-id, viewer-addr: recipient-addr }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (confirm-ownership object-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq recipient-addr tx-sender)) ERR_INVALID_TOKEN)

    (map-delete viewer-authorization { object-id: object-id, viewer-addr: recipient-addr })

    (if (check-if-monitored object-id recipient-addr)
      (map-delete observer-watchlist { observer-addr: recipient-addr, observed-object: object-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC INTERFACE - OWNERSHIP TRANSFER
;; ========================================

(define-public (reassign-ownership (object-id uint) (successor-addr principal))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (confirm-ownership object-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq successor-addr tx-sender)) ERR_INVALID_TOKEN)
    (asserts! (validate-principal-address successor-addr) ERR_INVALID_ADDRESS)

    (map-set debris-catalog
      { object-id: object-id }
      (merge catalog-entry { owner-principal: successor-addr })
    )

    (map-set viewer-authorization
      { object-id: object-id, viewer-addr: successor-addr }
      {
        is-authorized: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC INTERFACE - VALIDATION PROCEDURES
;; ========================================

(define-public (authenticate-with-token (object-id uint) (token-value uint) (operation-label (string-ascii 32)))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
      (auth-entry (unwrap! (map-get? viewer-authorization { object-id: object-id, viewer-addr: tx-sender }) ERR_ACCESS_DENIED))
      (hash-result (+ object-id block-height (get weight-measurement catalog-entry)))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (verify-viewer-access object-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len operation-label) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len operation-label) u33) ERR_INVALID_FORMAT)
    (asserts! (> token-value u0) ERR_INVALID_TOKEN)

    (asserts! (is-eq (mod hash-result u1000) (mod token-value u1000)) ERR_INVALID_TOKEN)

    (map-set viewer-authorization
      { object-id: object-id, viewer-addr: tx-sender }
      (merge auth-entry { authorization-height: block-height })
    )

    (ok hash-result)
  )
)

(define-public (record-event-log (object-id uint) (event-label (string-ascii 32)) (event-description (string-ascii 96)))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (verify-viewer-access object-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len event-label) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len event-label) u33) ERR_INVALID_FORMAT)
    (asserts! (> (len event-description) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len event-description) u97) ERR_INVALID_FORMAT)

    (map-set viewer-authorization
      { object-id: object-id, viewer-addr: tx-sender }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-data-consistency (object-id uint))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
      (owner-auth (map-get? viewer-authorization { object-id: object-id, viewer-addr: (get owner-principal catalog-entry) }))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (confirm-ownership object-id tx-sender) ERR_NOT_AUTHORIZED)

    (asserts! (is-some owner-auth) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get designation catalog-entry)) u0) (< (len (get designation catalog-entry)) u65)) ERR_INVALID_FORMAT)
    (asserts! (and (> (get weight-measurement catalog-entry) u0) (< (get weight-measurement catalog-entry) u1000000000)) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get origin-ref catalog-entry)) u0) (< (len (get origin-ref catalog-entry)) u33)) ERR_INVALID_SOURCE)
    (asserts! (and (> (len (get notes catalog-entry)) u0) (< (len (get notes catalog-entry)) u129)) ERR_INVALID_FORMAT)
    (asserts! (validate-tag-collection (get category-tags catalog-entry)) ERR_INVALID_FORMAT)

    (ok true)
  )
)

;; ========================================
;; PUBLIC INTERFACE - ADMIN OPERATIONS
;; ========================================

(define-public (execute-forced-transfer (object-id uint) (override-addr principal) (justification (string-ascii 64)))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender DEPLOYER_ADDRESS) ERR_NOT_AUTHORIZED)
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (validate-principal-address override-addr) ERR_INVALID_ADDRESS)
    (asserts! (> (len justification) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len justification) u65) ERR_INVALID_FORMAT)
    (asserts! (not (is-eq override-addr (get owner-principal catalog-entry))) ERR_INVALID_TOKEN)

    (map-set debris-catalog
      { object-id: object-id }
      (merge catalog-entry { owner-principal: override-addr })
    )

    (map-set viewer-authorization
      { object-id: object-id, viewer-addr: override-addr }
      {
        is-authorized: true,
        authorized-by: DEPLOYER_ADDRESS,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-all-authorizations (object-id uint))
  (let
    (
      (catalog-entry (unwrap! (map-get? debris-catalog { object-id: object-id }) ERR_NOT_FOUND))
    )
    (asserts! (verify-object-exists object-id) ERR_NOT_FOUND)
    (asserts! (confirm-ownership object-id tx-sender) ERR_NOT_AUTHORIZED)

    (map-set viewer-authorization
      { object-id: object-id, viewer-addr: tx-sender }
      { 
        is-authorized: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

