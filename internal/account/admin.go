package account

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/baseveo/baseveo-go/httperror"
)

// Identity headers set by the gateway, which removes any value a client sends.
const (
	RoleHeader  = "X-Baseveo-Role"
	serviceRole = "service_role"
)

const (
	defaultUsersPerPage = 50
	maximumUsersPerPage = 1000
)

type createUserRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type usersResponse struct {
	Users []userResponse `json:"users"`
	Total int            `json:"total"`
}

// registerAdmin mounts the user administration routes, for the Studio and server code holding
// the service_role key.
func (handler *Handler) registerAdmin(router *http.ServeMux) {
	router.Handle("GET /admin/users", requireServiceRole(handler.listUsers))
	router.Handle("POST /admin/users", requireServiceRole(handler.createUser))
	router.Handle("DELETE /admin/users/{id}", requireServiceRole(handler.deleteUser))
}

// requireServiceRole lets only service_role callers through. The gateway gives the role of
// the API key, or authenticated for a user token, so a signed-in user is refused too.
func requireServiceRole(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.Header.Get(RoleHeader) {
		case "":
			writeError(writer, http.StatusUnauthorized, "missing_identity", "requests must come through the gateway")
		case serviceRole:
			next(writer, request)
		default:
			writeError(writer, http.StatusForbidden, "forbidden", "user administration needs the service_role key")
		}
	})
}

func (handler *Handler) listUsers(writer http.ResponseWriter, request *http.Request) {
	parameters := request.URL.Query()
	page, validPage := positiveParameter(parameters.Get("page"), 1)
	if !validPage {
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: "invalid_integer", Message: "page must be a positive integer", Parameter: "page",
		})
		return
	}
	perPage, validPerPage := positiveParameter(parameters.Get("per_page"), defaultUsersPerPage)
	if !validPerPage || perPage > maximumUsersPerPage {
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: "invalid_integer",
			Message: "per_page must be an integer from 1 to " + strconv.Itoa(maximumUsersPerPage), Parameter: "per_page",
		})
		return
	}

	found, err := handler.service.ListUsers(request.Context(), UserQuery{
		EmailContains: parameters.Get("email"),
		Limit:         perPage,
		Offset:        (page - 1) * perPage,
	})
	if err != nil {
		writeInternalError(writer, request, err)
		return
	}
	response := usersResponse{Users: make([]userResponse, len(found.Users)), Total: found.Total}
	for index, user := range found.Users {
		response.Users[index] = newUserResponse(user)
	}
	writeJSON(writer, http.StatusOK, response)
}

func (handler *Handler) createUser(writer http.ResponseWriter, request *http.Request) {
	var body createUserRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}

	user, err := handler.service.CreateUser(request.Context(), body.Email, body.Password)
	switch {
	case writeCredentialsError(writer, err):
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusCreated, newUserResponse(user))
	}
}

func (handler *Handler) deleteUser(writer http.ResponseWriter, request *http.Request) {
	err := handler.service.DeleteUser(request.Context(), request.PathValue("id"))
	switch {
	case errors.Is(err, ErrUserNotFound):
		writeError(writer, http.StatusNotFound, "user_not_found", ErrUserNotFound.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writer.WriteHeader(http.StatusNoContent)
	}
}

// positiveParameter reads a query parameter that must be an integer of at least 1, or gives
// fallback when it is absent.
func positiveParameter(value string, fallback int) (int, bool) {
	if value == "" {
		return fallback, true
	}
	number, err := strconv.Atoi(value)
	if err != nil || number < 1 {
		return 0, false
	}
	return number, true
}
