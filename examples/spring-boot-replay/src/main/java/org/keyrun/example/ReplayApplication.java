package org.keyrun.example;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import tools.jackson.databind.ObjectMapper;

@SpringBootApplication
public class ReplayApplication {
    private static final int MAX_INPUT = 36 * 1024;

    public static void main(String[] args) {
        try {
            var mapper = new ObjectMapper();
            byte[] bytes = System.in.readNBytes(MAX_INPUT + 1);
            if (bytes.length > MAX_INPUT) {
                throw new IllegalArgumentException("replay input limit exceeded");
            }
            Input input = mapper.readValue(bytes, Input.class);
            if (input.repeat < 2 || input.repeat > 5 || input.pages.isEmpty() || input.pages.size() > 8) {
                throw new IllegalArgumentException("invalid replay limits");
            }
            List<Contact> contacts = input.pages.stream().flatMap(page -> page.contacts.stream()).toList();
            if (contacts.isEmpty() || contacts.size() > 32) {
                throw new IllegalArgumentException("invalid replay contact count");
            }
            List<List<Identity>> states = new ArrayList<>();
            try (var app = new SpringApplicationBuilder(ReplayApplication.class)
                    .web(WebApplicationType.NONE)
                    .properties(Map.of("spring.main.banner-mode", "off", "logging.level.root", "OFF",
                            "spring.datasource.url", "jdbc:h2:mem:keyrun-case"))
                    .run()) {
                CrmImporter importer = app.getBean(CrmImporter.class);
                for (int sync = 0; sync < input.repeat; sync++) {
                    importer.sync(contacts);
                    states.add(importer.storedIdentities());
                }
            }
            System.out.println(mapper.writeValueAsString(new Output(states)));
        } catch (Exception error) {
            System.err.println("CRM replay failed to complete");
            System.exit(1);
        }
    }

    record Input(int repeat, List<Page> pages) {}
    record Page(List<Contact> contacts) {}
    record Contact(Identity identity, Phone phone) {}
    record Identity(int account, int contact) {}
    record Phone(String state, Integer suffix) {
        String value() {
            return switch (state) {
                case "missing", "null" -> null;
                case "empty" -> "";
                case "value" -> {
                    if (suffix == null || suffix < 0 || suffix > 99) {
                        throw new IllegalArgumentException("invalid fixture phone");
                    }
                    yield String.format(java.util.Locale.ROOT, "+1 202-555-01%02d", suffix);
                }
                default -> throw new IllegalArgumentException("unsupported fixture phone state");
            };
        }
    }
    record Output(List<List<Identity>> identitiesAfterEachSync) {}
}
