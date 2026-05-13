import json
import os
import random
import string
from datetime import datetime
from typing import List, Optional

# ==================== МОДЕЛЬ (Model) ====================

class PasswordRecord:
    """Класс модели парольной записи"""

    def __init__(self, service: str, username: str, password: str, created_at: str = None):
        self._service = service
        self._username = username
        self._password = password
        self._created_at = created_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Инкапсуляция через свойства
    @property
    def service(self) -> str:
        return self._service

    @service.setter
    def service(self, value: str):
        if not value or not value.strip():
            raise ValueError("Название сервиса не может быть пустым")
        self._service = value.strip()

    @property
    def username(self) -> str:
        return self._username

    @username.setter
    def username(self, value: str):
        if not value or not value.strip():
            raise ValueError("Имя пользователя не может быть пустым")
        self._username = value.strip()

    @property
    def password(self) -> str:
        return self._password

    @password.setter
    def password(self, value: str):
        if not value or not value.strip():
            raise ValueError("Пароль не может быть пустым")
        self._password = value.strip()

    @property
    def created_at(self) -> str:
        return self._created_at

    def to_dict(self) -> dict:
        """Преобразование в словарь для JSON"""
        return {
            "service": self._service,
            "username": self._username,
            "password": self._password,
            "created_at": self._created_at
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'PasswordRecord':
        """Создание из словаря"""
        return cls(
            service=data["service"],
            username=data["username"],
            password=data["password"],
            created_at=data.get("created_at")
        )

    def __str__(self) -> str:
        return f"Сервис: {self._service}\nЛогин: {self._username}\nПароль: {self._password}\nСоздан: {self._created_at}"


# Наследование для специальных типов паролей (полиморфизм)
class SecurePasswordRecord(PasswordRecord):
    """Расширенный класс для особо важных паролей"""

    def __init__(self, service: str, username: str, password: str, security_level: str = "high"):
        super().__init__(service, username, password)
        self.security_level = security_level

    def to_dict(self) -> dict:
        data = super().to_dict()
        data["security_level"] = self.security_level
        data["type"] = "secure"
        return data

    def __str__(self) -> str:
        return super().__str__() + f"\nУровень защиты: {self.security_level} ⭐"


# ==================== КОНТРОЛЛЕР (Controller) ====================

class PasswordManager:
    """Контроллер для управления паролями"""

    def __init__(self, data_file: str = "passwords.json"):
        self.data_file = data_file
        self.passwords: List[PasswordRecord] = []
        self.load_data()

    def add_password(self, service: str, username: str, password: str, secure: bool = False) -> bool:
        """Добавление нового пароля"""
        try:
            if secure:
                record = SecurePasswordRecord(service, username, password)
            else:
                record = PasswordRecord(service, username, password)

            # Проверка на дубликат
            if any(p.service.lower() == service.lower() for p in self.passwords):
                raise ValueError(f"Сервис '{service}' уже существует в базе")

            self.passwords.append(record)
            self.save_data()
            return True
        except ValueError as e:
            raise e

    def get_all_passwords(self) -> List[PasswordRecord]:
        """Получение всех записей"""
        return self.passwords

    def get_password_by_service(self, service: str) -> Optional[PasswordRecord]:
        """Поиск пароля по сервису"""
        for p in self.passwords:
            if p.service.lower() == service.lower():
                return p
        return None

    def delete_password(self, service: str) -> bool:
        """Удаление пароля по сервису"""
        for i, p in enumerate(self.passwords):
            if p.service.lower() == service.lower():
                del self.passwords[i]
                self.save_data()
                return True
        return False

    def update_password(self, service: str, new_password: str) -> bool:
        """Обновление пароля для сервиса"""
        record = self.get_password_by_service(service)
        if record:
            record.password = new_password
            self.save_data()
            return True
        return False

    def search_passwords(self, query: str) -> List[PasswordRecord]:
        """Поиск записей по сервису или логину"""
        query_lower = query.lower()
        return [p for p in self.passwords
                if query_lower in p.service.lower() or query_lower in p.username.lower()]

    def save_data(self):
        """Сохранение данных в JSON"""
        try:
            data = [p.to_dict() for p in self.passwords]
            with open(self.data_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception as e:
            print(f"Ошибка сохранения: {e}")

    def load_data(self):
        """Загрузка данных из JSON"""
        if os.path.exists(self.data_file):
            try:
                with open(self.data_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    self.passwords = []
                    for item in data:
                        if item.get("type") == "secure":
                            record = SecurePasswordRecord(
                                item["service"],
                                item["username"],
                                item["password"],
                                item.get("security_level", "high")
                            )
                        else:
                            record = PasswordRecord.from_dict(item)
                        self.passwords.append(record)
            except Exception as e:
                print(f"Ошибка загрузки: {e}")
                self.passwords = []


# ==================== ГЕНЕРАТОР ПАРОЛЕЙ ====================

class PasswordGenerator:
    """Класс для генерации паролей"""

    @staticmethod
    def generate(length: int = 12, use_uppercase: bool = True,
                 use_digits: bool = True, use_symbols: bool = True) -> str:
        """Генерация случайного пароля"""
        if length < 4:
            raise ValueError("Длина пароля должна быть не менее 4 символов")
        if length > 128:
            raise ValueError("Длина пароля не должна превышать 128 символов")

        lowercase = string.ascii_lowercase
        characters = lowercase

        if use_uppercase:
            characters += string.ascii_uppercase
        if use_digits:
            characters += string.digits
        if use_symbols:
            characters += "!@#$%^&*()_+-=[]{}|;:,.<>?"

        # Гарантируем наличие хотя бы одного символа из каждой выбранной категории
        password = []
        if use_uppercase:
            password.append(random.choice(string.ascii_uppercase))
        if use_digits:
            password.append(random.choice(string.digits))
        if use_symbols:
            password.append(random.choice("!@#$%^&*()_+-=[]{}|;:,.<>?"))

        # Заполняем остальную длину
        remaining_length = length - len(password)
        if remaining_length > 0:
            password.extend(random.choice(characters) for _ in range(remaining_length))

        # Перемешиваем
        random.shuffle(password)
        return ''.join(password)

    @staticmethod
    def generate_memorable(words_count: int = 3) -> str:
        """Генерация запоминающегося пароля из слов"""
        words = ["apple", "banana", "cherry", "dragon", "eagle", "falcon",
                 "guitar", "harmony", "insight", "journey", "knight", "legend",
                 "mountain", "nebula", "ocean", "phoenix", "quantum", "rainbow",
                 "star", "thunder", "unity", "violet", "wonder", "xenon",
                 "yellow", "zenith"]

        selected = random.sample(words, min(words_count, len(words)))
        separator = random.choice([".", "-", "_", "@", "#"])
        password = separator.join(selected)

        # Добавляем цифры в конец
        password += str(random.randint(10, 99))
        return password


# ==================== ПРЕДСТАВЛЕНИЕ (View) ====================

class ConsoleView:
    """Класс для работы с консольным интерфейсом"""

    @staticmethod
    def clear_screen():
        """Очистка экрана"""
        os.system('cls' if os.name == 'nt' else 'clear')

    @staticmethod
    def show_menu():
        """Отображение главного меню"""
        ConsoleView.clear_screen()
        print("╔══════════════════════════════════════════════════════════╗")
        print("║              PASSWORD MANAGER v1.0                      ║")
        print("╠══════════════════════════════════════════════════════════╣")
        print("║  1. Добавить новый пароль                               ║")
        print("║  2. Просмотреть все пароли                              ║")
        print("║  3. Найти пароль по сервису                             ║")
        print("║  4. Обновить пароль                                     ║")
        print("║  5. Удалить пароль                                      ║")
        print("║  6. Поиск по сервису/логину                             ║")
        print("║  7. Генерация пароля                                    ║")
        print("║  8. Выход                                               ║")
        print("╚══════════════════════════════════════════════════════════╝")
        print()

    @staticmethod
    def show_password_generator_menu():
        """Меню генерации пароля"""
        ConsoleView.clear_screen()
        print("╔══════════════════════════════════════════════════════════╗")
        print("║                 ГЕНЕРАЦИЯ ПАРОЛЯ                         ║")
        print("╠══════════════════════════════════════════════════════════╣")
        print("║  1. Простой пароль (стандартный)                        ║")
        print("║  2. Сложный пароль (все символы)                        ║")
        print("║  3. Запоминающийся пароль (из слов)                     ║")
        print("║  4. Настроить параметры вручную                         ║")
        print("║  5. Назад                                               ║")
        print("╚══════════════════════════════════════════════════════════╝")
        print()

    @staticmethod
    def show_passwords(passwords: List[PasswordRecord], title: str = "Список паролей"):
        """Отображение списка паролей"""
        ConsoleView.clear_screen()
        print(f"╔══════════════════════════════════════════════════════════╗")
        print(f"║{title:^54}║")
        print(f"╚══════════════════════════════════════════════════════════╝")
        print()

        if not passwords:
            print("📭 Паролей не найдено")
        else:
            for i, pwd in enumerate(passwords, 1):
                print(f"{i}. {pwd}")
                print("-" * 54)

        print(f"\n📊 Всего записей: {len(passwords)}")
        input("\nНажмите Enter для продолжения...")

    @staticmethod
    def get_input(prompt: str, allow_empty: bool = False) -> str:
        """Получение ввода от пользователя"""
        while True:
            value = input(prompt).strip()
            if value or allow_empty:
                return value
            ConsoleView.show_error("Поле не может быть пустым!")

    @staticmethod
    def get_password_input() -> str:
        """Получение пароля с подтверждением"""
        while True:
            password = ConsoleView.get_input("Введите пароль: ")
            confirm = ConsoleView.get_input("Подтвердите пароль: ")

            if password == confirm:
                return password
            ConsoleView.show_error("Пароли не совпадают!")

    @staticmethod
    def get_generator_settings():
        """Получение настроек генерации пароля"""
        print("\n⚙️ НАСТРОЙКИ ГЕНЕРАЦИИ:")

        while True:
            try:
                length = int(ConsoleView.get_input("Длина пароля (4-128) [12]: ") or "12")
                if 4 <= length <= 128:
                    break
                ConsoleView.show_error("Длина должна быть от 4 до 128")
            except ValueError:
                ConsoleView.show_error("Введите число!")

        use_uppercase = ConsoleView.get_input("Использовать заглавные буквы? (y/n) [y]: ").lower() != 'n'
        use_digits = ConsoleView.get_input("Использовать цифры? (y/n) [y]: ").lower() != 'n'
        use_symbols = ConsoleView.get_input("Использовать спецсимволы? (y/n) [y]: ").lower() != 'n'

        return length, use_uppercase, use_digits, use_symbols

    @staticmethod
    def show_message(message: str, is_error: bool = False):
        """Отображение сообщения"""
        if is_error:
            print(f"\n❌ ОШИБКА: {message}")
        else:
            print(f"\n✅ {message}")
        input("\nНажмите Enter для продолжения...")

    @staticmethod
    def show_error(message: str):
        """Отображение ошибки"""
        print(f"\n❌ ОШИБКА: {message}")

    @staticmethod
    def show_success(message: str):
        """Отображение успеха"""
        print(f"\n✅ {message}")


# ==================== ГЛАВНОЕ ПРИЛОЖЕНИЕ ====================

class PasswordManagerApp:
    """Главный класс приложения"""

    def __init__(self):
        self.manager = PasswordManager()
        self.view = ConsoleView()
        self.generator = PasswordGenerator()

    def run(self):
        """Запуск приложения"""
        while True:
            self.view.show_menu()
            choice = self.view.get_input("Выберите опцию (1-8): ", allow_empty=True)

            if choice == "1":
                self.add_password()
            elif choice == "2":
                self.view_all_passwords()
            elif choice == "3":
                self.view_password()
            elif choice == "4":
                self.update_password()
            elif choice == "5":
                self.delete_password()
            elif choice == "6":
                self.search_passwords()
            elif choice == "7":
                self.generate_password_menu()
            elif choice == "8":
                self.view.show_message("До свидания!")
                break
            else:
                self.view.show_error("Неверный выбор! Попробуйте снова (1-8)")

    def add_password(self):
        """Добавление нового пароля"""
        try:
            self.view.clear_screen()
            print("╔══════════════════════════════════════════════════════════╗")
            print("║               ДОБАВЛЕНИЕ НОВОГО ПАРОЛЯ                  ║")
            print("╚══════════════════════════════════════════════════════════╝\n")

            service = self.view.get_input("Название сервиса: ")
            username = self.view.get_input("Имя пользователя/логин: ")

            print("\nХотите сгенерировать пароль? (y/n): ", end="")
            generate = input().lower() == 'y'

            if generate:
                password = self.generate_password_interactive()
                if not password:
                    return
            else:
                password = self.view.get_password_input()

            secure = self.view.get_input("Отметить как важный пароль? (y/n) [n]: ").lower() == 'y'

            self.manager.add_password(service, username, password, secure)
            self.view.show_success(f"Пароль для '{service}' успешно добавлен!")

        except ValueError as e:
            self.view.show_error(str(e))
        except Exception as e:
            self.view.show_error(f"Ошибка: {e}")

    def view_all_passwords(self):
        """Просмотр всех паролей"""
        passwords = self.manager.get_all_passwords()
        self.view.show_passwords(passwords, "ВСЕ ПАРОЛИ")

    def view_password(self):
        """Просмотр пароля по сервису"""
        service = self.view.get_input("Введите название сервиса: ")
        password = self.manager.get_password_by_service(service)

        if password:
            self.view.clear_screen()
            print("╔══════════════════════════════════════════════════════════╗")
            print("║                  ИНФОРМАЦИЯ О ПАРОЛЕ                    ║")
            print("╚══════════════════════════════════════════════════════════╝\n")
            print(password)
            input("\nНажмите Enter для продолжения...")
        else:
            self.view.show_error(f"Сервис '{service}' не найден!")

    def update_password(self):
        """Обновление пароля"""
        service = self.view.get_input("Введите название сервиса для обновления: ")

        if not self.manager.get_password_by_service(service):
            self.view.show_error(f"Сервис '{service}' не найден!")
            return

        print("\nХотите сгенерировать новый пароль? (y/n): ", end="")
        generate = input().lower() == 'y'

        if generate:
            new_password = self.generate_password_interactive()
            if not new_password:
                return
        else:
            new_password = self.view.get_password_input()

        if self.manager.update_password(service, new_password):
            self.view.show_success(f"Пароль для '{service}' обновлен!")
        else:
            self.view.show_error("Ошибка при обновлении пароля!")

    def delete_password(self):
        """Удаление пароля"""
        service = self.view.get_input("Введите название сервиса для удаления: ")

        password = self.manager.get_password_by_service(service)
        if not password:
            self.view.show_error(f"Сервис '{service}' не найден!")
            return

        print(f"\nВы действительно хотите удалить пароль для '{service}'? (y/n): ", end="")
        if input().lower() == 'y':
            if self.manager.delete_password(service):
                self.view.show_success(f"Пароль для '{service}' удален!")
            else:
                self.view.show_error("Ошибка при удалении!")

    def search_passwords(self):
        """Поиск паролей"""
        query = self.view.get_input("Введите поисковый запрос (сервис или логин): ")
        results = self.manager.search_passwords(query)
        self.view.show_passwords(results, f"РЕЗУЛЬТАТЫ ПОИСКА: {query}")

    def generate_password_menu(self):
        """Меню генерации пароля"""
        while True:
            self.view.show_password_generator_menu()
            choice = self.view.get_input("Выберите опцию (1-5): ", allow_empty=True)

            if choice == "1":
                password = self.generator.generate(12, True, True, True)
                self.show_generated_password(password)
                break
            elif choice == "2":
                password = self.generator.generate(16, True, True, True)
                self.show_generated_password(password)
                break
            elif choice == "3":
                password = self.generator.generate_memorable(3)
                self.show_generated_password(password)
                break
            elif choice == "4":
                length, uppercase, digits, symbols = self.view.get_generator_settings()
                password = self.generator.generate(length, uppercase, digits, symbols)
                self.show_generated_password(password)
                break
            elif choice == "5":
                break
            else:
                self.view.show_error("Неверный выбор!")

    def generate_password_interactive(self) -> Optional[str]:
        """Интерактивная генерация пароля"""
        while True:
            print("\nВыберите тип пароля:")
            print("  1. Простой (12 символов)")
            print("  2. Сложный (16 символов)")
            print("  3. Запоминающийся (из слов)")
            print("  4. Свои настройки")
            print("  5. Отмена")

            choice = input("Ваш выбор (1-5): ").strip()

            try:
                if choice == "1":
                    return self.generator.generate(12, True, True, True)
                elif choice == "2":
                    return self.generator.generate(16, True, True, True)
                elif choice == "3":
                    return self.generator.generate_memorable(3)
                elif choice == "4":
                    length, uppercase, digits, symbols = self.view.get_generator_settings()
                    return self.generator.generate(length, uppercase, digits, symbols)
                elif choice == "5":
                    return None
                else:
                    self.view.show_error("Неверный выбор!")
            except ValueError as e:
                self.view.show_error(str(e))

    def show_generated_password(self, password: str):
        """Показать сгенерированный пароль"""
        self.view.clear_screen()
        print("╔══════════════════════════════════════════════════════════╗")
        print("║                СГЕНЕРИРОВАННЫЙ ПАРОЛЬ                   ║")
        print("╚══════════════════════════════════════════════════════════╝\n")
        print(f"🔐 Пароль: {password}")
        print(f"📏 Длина: {len(password)} символов")
        print("\n✅ Пароль скопирован в буфер обмена? (Вручную)")
        input("\nНажмите Enter для продолжения...")


# ==================== ЗАПУСК ПРИЛОЖЕНИЯ ====================

def main():
    """Точка входа в приложение"""
    try:
        app = PasswordManagerApp()
        app.run()
    except KeyboardInterrupt:
        print("\n\n👋 До свидания!")
    except Exception as e:
        print(f"\n❌ Критическая ошибка: {e}")


if __name__ == "__main__":
    main()ы
