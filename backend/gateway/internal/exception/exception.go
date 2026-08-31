package exception

import (
	"github.com/go-playground/validator/v10"
	"github.com/gofiber/fiber/v3"

	"github.com/ridwanmuh3/tasktify/gateway/internal/model"
)

func NewErrorHandler() fiber.ErrorHandler {
	return func(ctx fiber.Ctx, err error) error {
		code := fiber.StatusInternalServerError
		message := fiber.ErrInternalServerError.Message

		if e, ok := err.(*fiber.Error); ok {
			code = e.Code
			message = e.Error()
		}

		data := fiber.Map{"message": message}

		if validationErrors, ok := err.(validator.ValidationErrors); ok {
			code = fiber.StatusBadRequest
			var fieldErrors []string
			for _, ve := range validationErrors {
				fieldErrors = append(fieldErrors, ve.Error())
			}
			data["errors"] = fieldErrors
		}

		return ctx.Status(code).JSON(model.Response[any]{
			Status: code,
			Error:  data,
		})
	}
}
